// Copyright 2019 Aporeto Inc.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//     http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tglib

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"

	"golang.org/x/crypto/pbkdf2"
)

const (
	// csencryptedPrivateKeyHeader is the PEM header of the CSA envelope format (see EncryptPrivateKey).
	csencryptedPrivateKeyHeader = "CSA ENCRYPTED PRIVATE KEY"

	// csaVersion is the CSA envelope format version.
	csaVersion = 1

	// csaKDFIterations is the PBKDF2-SHA256 iteration count recommended by CNSA 1.0 for 256-bit keys.
	csaKDFIterations = 210000

	// csaKDFSaltSize is the PBKDF2 salt size, in bytes.
	csaKDFSaltSize = 32

	// csaGCMNonceSize is the AES-GCM nonce size, in bytes.
	csaGCMNonceSize = 12

	// csaGCMKeySize is the AES key size, in bytes (AES-256).
	csaGCMKeySize = 32

	// csaGCMTagSize is the AES-GCM tag size, in bytes.
	csaGCMTagSize = 16
)

// csaKDFOID is the OID of PBKDF2, carried in the envelope so a future format change stays decodable.
var csaKDFOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

// PrivateKeyGenerator is the type of function that can generate a crypto.PrivateKey.
type PrivateKeyGenerator func() (crypto.PrivateKey, error)

// csaEnvelope is the ASN.1 structure of a CSA envelope encrypted private key:
//
//	csaEnvelope ::= SEQUENCE {
//	    version      INTEGER,                  -- 1
//	    kdf          OBJECT IDENTIFIER,        -- PBKDF2 (1.2.840.113549.1.5.12)
//	    kdfSalt      OCTET STRING,             -- 32 bytes
//	    kdfIteration INTEGER,                  -- 210000
//	    keyType      IA5String,                -- original PEM block type
//	    keyNonce     OCTET STRING,             -- 12 bytes AES-GCM nonce
//	    encryptedKey OCTET STRING              -- AES-256-GCM, AAD = DER prefix of the header
//	}
//
// The DER encoding of the first five fields is used as the GCM additional
// authenticated data, so the header cannot be tampered with undetected.
type csaEnvelope struct {
	Version      int
	KDF          asn1.ObjectIdentifier
	KDFSalt      []byte
	KDFIteration int
	KeyType      string
	KeyNonce     []byte
	EncryptedKey []byte
}

// csaHeader is the prefix of csaEnvelope used as GCM additional authenticated
// data. It must marshal to exactly the DER prefix of csaEnvelope.
type csaHeader struct {
	Version      int
	KDF          asn1.ObjectIdentifier
	KDFSalt      []byte
	KDFIteration int
	KeyType      string
}

// ECPrivateKeyGenerator generates an ECDSA private key on P-384, the CNSA 1.0 minimum curve.
func ECPrivateKeyGenerator() (crypto.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
}

// ECPrivateKeyGeneratorForCurve generates an ECDSA private key on the given curve, the escape hatch for legacy keys below the CNSA profiles.
func ECPrivateKeyGeneratorForCurve(curve elliptic.Curve) PrivateKeyGenerator {
	return func() (crypto.PrivateKey, error) {
		return ecdsa.GenerateKey(curve, rand.Reader)
	}
}

// RSAPrivateKeyGenerator generates a RSA private key with a 3072-bit modulus, the CNSA 1.0 minimum.
func RSAPrivateKeyGenerator() (crypto.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
}

// RSAPrivateKeyGeneratorForBits generates a RSA private key with the given modulus size, the escape hatch for legacy keys below 3072 bits.
func RSAPrivateKeyGeneratorForBits(bits int) PrivateKeyGenerator {
	return func() (crypto.PrivateKey, error) {
		return rsa.GenerateKey(rand.Reader, bits)
	}
}

// KeyToPEM converts the given crypto.PrivateKey to *pem.Block .
func KeyToPEM(key any) (*pem.Block, error) {

	var err error
	var b []byte
	var t string

	switch k := key.(type) {

	case *ecdsa.PrivateKey:
		if b, err = x509.MarshalECPrivateKey(k); err != nil {
			return nil, err
		}
		t = ecPrivateKeyHeader

	case *rsa.PrivateKey:
		b = x509.MarshalPKCS1PrivateKey(k)
		t = rsaPrivateKeyHeader

	default:
		return nil, fmt.Errorf("given key is not compatible: %T", k)
	}

	return &pem.Block{
		Type:  t,
		Bytes: b,
	}, nil
}

// PEMToKey loads a decrypted pem block and returns a crypto.PrivateKey
func PEMToKey(keyBlock *pem.Block) (crypto.PrivateKey, error) {

	switch keyBlock.Type {
	case ecPrivateKeyHeader:
		return x509.ParseECPrivateKey(keyBlock.Bytes)
	case rsaPrivateKeyHeader:
		return x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case privateKeyHeader:
		return x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key type: %q", keyBlock.Type)
	}
}

// DecryptPrivateKey decrypts the given private key. It supports the CSA
// envelope format and the legacy RFC 1423 format (x509.EncryptPEMBlock: MD5
// KDF, one iteration, no integrity protection); unencrypted blocks are
// returned as-is. Decrypting a legacy block warns through slog at Warn level.
func DecryptPrivateKey(keyBlock *pem.Block, password string) (*pem.Block, error) {

	if keyBlock == nil {
		return nil, errors.New("unable to decrypt private key: nil PEM block")
	}

	if keyBlock.Type == csencryptedPrivateKeyHeader {
		return csaDecrypt(keyBlock, password)
	}

	// Legacy blocks keep their original PEM type with Proc-Type/DEK-Info headers, so the encrypted check must come first.
	if !x509.IsEncryptedPEMBlock(keyBlock) { //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
		return keyBlock, nil
	}

	slog.Warn("private key is encrypted with the legacy RFC 1423 format (MD5 KDF, one iteration, no integrity): re-encrypt it with EncryptPrivateKey to upgrade it to the CSA format", "type", keyBlock.Type)

	if password == "" {
		return nil, errors.New("unable to decrypt private key: empty password")
	}

	data, err := x509.DecryptPEMBlock(keyBlock, []byte(password)) //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
	if err != nil {
		return nil, err
	}

	return &pem.Block{
		Type:  keyBlock.Type,
		Bytes: data,
	}, nil
}

// DecryptPrivateKeyPEM decrypts the given private key PEM bytes.
func DecryptPrivateKeyPEM(key []byte, password string) (*pem.Block, error) {

	keyBlock, _ := pem.Decode(key)
	if keyBlock == nil {
		return nil, errors.New("unable to decode private key PEM data")
	}

	return DecryptPrivateKey(keyBlock, password)
}

// EncryptPrivateKey encrypts the given private key with the CSA envelope
// format. Keys already encrypted (CSA or legacy RFC 1423) are decrypted
// and re-encrypted, so encrypting an existing key upgrades it.
func EncryptPrivateKey(keyBlock *pem.Block, password string) (*pem.Block, error) {

	if keyBlock == nil {
		return nil, errors.New("unable to encrypt private key: nil PEM block")
	}

	if password == "" {
		return nil, errors.New("unable to encrypt private key: empty password")
	}

	if keyBlock.Type == csencryptedPrivateKeyHeader {
		decrypted, err := csaDecrypt(keyBlock, password)
		if err != nil {
			return nil, fmt.Errorf("unable to re-encrypt existing CSA encrypted private key: %w", err)
		}
		return csaEncrypt(decrypted.Bytes, decrypted.Type, password)
	}

	if x509.IsEncryptedPEMBlock(keyBlock) { //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
		decrypted, err := x509.DecryptPEMBlock(keyBlock, []byte(password)) //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
		if err != nil {
			return nil, fmt.Errorf("unable to re-encrypt existing encrypted private key: %w", err)
		}
		return csaEncrypt(decrypted, keyBlock.Type, password)
	}

	return csaEncrypt(keyBlock.Bytes, keyBlock.Type, password)
}

// EncryptPrivateKeyPEM encrypts the given private key PEM bytes with the CSA
// envelope format (see EncryptPrivateKey).
func EncryptPrivateKeyPEM(key []byte, password string) (*pem.Block, error) {

	keyBlock, _ := pem.Decode(key)
	if keyBlock == nil {
		return nil, errors.New("unable to decode private key PEM data")
	}

	return EncryptPrivateKey(keyBlock, password)
}

// PrivateKeyStrength returns a human-readable description of the strength of
// the given key, e.g. "ECDSA P-384" or "RSA 3072 bits".
func PrivateKeyStrength(key crypto.PrivateKey) string {

	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return fmt.Sprintf("ECDSA P-%d", k.Curve.Params().BitSize)
	case *rsa.PrivateKey:
		return fmt.Sprintf("RSA %d bits", k.N.BitLen())
	default:
		return fmt.Sprintf("%T", key)
	}
}

// CheckPrivateKeyCNSA warns if the given private key is outside the CNSA 1.0
// profiles (ECDSA P-384, RSA 3072 bits).
func CheckPrivateKeyCNSA(key crypto.PrivateKey) {

	if strength, ok := privateKeyCNSAStrength(key); !ok {
		slog.Warn("the private key is outside the CNSA 1.0 profiles", "key", strength)
	}
}

// CheckPublicKeyCNSA warns if the given public key is outside the CNSA 1.0
// profiles (ECDSA P-384, RSA 3072 bits).
func CheckPublicKeyCNSA(key crypto.PublicKey) {

	if strength, ok := publicKeyCNSAStrength(key); !ok {
		slog.Warn("the public key is outside the CNSA 1.0 profiles", "key", strength)
	}
}

// csaEncrypt encrypts the given DER private key with the CSA envelope format
// and returns the encrypted PEM block.
func csaEncrypt(der []byte, keyType string, password string) (*pem.Block, error) {

	salt := make([]byte, csaKDFSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	nonce := make([]byte, csaGCMNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	header, err := asn1.Marshal(csaHeader{
		Version:      csaVersion,
		KDF:          csaKDFOID,
		KDFSalt:      salt,
		KDFIteration: csaKDFIterations,
		KeyType:      keyType,
	})
	if err != nil {
		return nil, err
	}

	key := pbkdf2.Key([]byte(password), salt, csaKDFIterations, csaGCMKeySize, sha256.New)

	blockCipher, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCMWithNonceSize(blockCipher, csaGCMNonceSize)
	if err != nil {
		return nil, err
	}

	encrypted := gcm.Seal(nil, nonce, der, header)

	envelope, err := asn1.Marshal(csaEnvelope{
		Version:      csaVersion,
		KDF:          csaKDFOID,
		KDFSalt:      salt,
		KDFIteration: csaKDFIterations,
		KeyType:      keyType,
		KeyNonce:     nonce,
		EncryptedKey: encrypted,
	})
	if err != nil {
		return nil, err
	}

	return &pem.Block{
		Type:  csencryptedPrivateKeyHeader,
		Bytes: envelope,
	}, nil
}

// csaDecrypt decrypts a CSA envelope PEM block and returns the decrypted key
// block, with the original PEM block type preserved.
func csaDecrypt(keyBlock *pem.Block, password string) (*pem.Block, error) {

	envelope := &csaEnvelope{}
	if _, err := asn1.Unmarshal(keyBlock.Bytes, envelope); err != nil {
		return nil, fmt.Errorf("unable to parse CSA encrypted private key: %w", err)
	}

	if envelope.Version != csaVersion {
		return nil, fmt.Errorf("unknown CSA encrypted private key version: %d", envelope.Version)
	}

	if !envelope.KDF.Equal(csaKDFOID) {
		return nil, fmt.Errorf("unknown CSA encrypted private key KDF: %v", envelope.KDF)
	}

	if envelope.KDFIteration < csaKDFIterations {
		return nil, fmt.Errorf(
			"CSA encrypted private key: %d KDF iterations, below the required %d",
			envelope.KDFIteration, csaKDFIterations,
		)
	}

	if len(envelope.KeyNonce) < csaGCMNonceSize {
		return nil, fmt.Errorf("CSA encrypted private key: nonce too short: %d bytes", len(envelope.KeyNonce))
	}

	// gcm.Seal returns ciphertext+tag only; the nonce lives in KeyNonce.
	if len(envelope.EncryptedKey) < csaGCMTagSize {
		return nil, fmt.Errorf("CSA encrypted private key: encrypted key too short: %d bytes", len(envelope.EncryptedKey))
	}

	// Re-marshaling the header reproduces the AAD byte-for-byte: encoding/asn1 is deterministic.
	header, err := asn1.Marshal(csaHeader{
		Version:      envelope.Version,
		KDF:          envelope.KDF,
		KDFSalt:      envelope.KDFSalt,
		KDFIteration: envelope.KDFIteration,
		KeyType:      envelope.KeyType,
	})
	if err != nil {
		return nil, err
	}

	key := pbkdf2.Key([]byte(password), envelope.KDFSalt, envelope.KDFIteration, csaGCMKeySize, sha256.New)

	blockCipher, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCMWithNonceSize(blockCipher, csaGCMNonceSize)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(
		nil,
		envelope.KeyNonce[:csaGCMNonceSize],
		envelope.EncryptedKey,
		header,
	)
	if err != nil {
		return nil, errors.New("unable to decrypt CSA encrypted private key: wrong password or corrupted key")
	}

	return &pem.Block{
		Type:  envelope.KeyType,
		Bytes: plaintext,
	}, nil
}

// signatureCNSAApproved reports whether the given certificate signature
// algorithm is approved by the CNSA 1.0 profiles (SHA-384 and above, with
// ECDSA or RSA, plus Ed25519).
func signatureCNSAApproved(alg x509.SignatureAlgorithm) bool {

	switch alg {
	case x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return true
	case x509.PureEd25519:
		return true
	default:
		return false
	}
}

// privateKeyCNSAStrength returns the strength description of the given private
// key and whether the key meets the CNSA 1.0 profiles (ECDSA P-384, RSA 3072
// bits).
func privateKeyCNSAStrength(key crypto.PrivateKey) (string, bool) {

	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve.Params().BitSize >= 384 {
			return "", true
		}
		return PrivateKeyStrength(key), false

	case *rsa.PrivateKey:
		if k.N.BitLen() >= 3072 {
			return "", true
		}
		return PrivateKeyStrength(key), false

	default:
		return fmt.Sprintf("%T", key), false
	}
}

// publicKeyCNSAStrength returns the strength description of the given public
// key and whether the key meets the CNSA 1.0 profiles (ECDSA P-384, RSA 3072
// bits).
func publicKeyCNSAStrength(key crypto.PublicKey) (string, bool) {

	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == nil {
			return "ECDSA public key with no curve", false
		}
		if k.Curve.Params().BitSize >= 384 {
			return "", true
		}
		return fmt.Sprintf("ECDSA P-%d", k.Curve.Params().BitSize), false

	case *rsa.PublicKey:
		if k.N.BitLen() >= 3072 {
			return "", true
		}
		return fmt.Sprintf("RSA %d bits", k.N.BitLen()), false

	default:
		return fmt.Sprintf("%T", key), false
	}
}
