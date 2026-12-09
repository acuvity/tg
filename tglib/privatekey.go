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
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"log/slog"

	"golang.org/x/crypto/pbkdf2"
)

const (
	// encryptedPrivateKeyHeader is the PEM header of the encrypted PKCS#8
	// format (see EncryptPrivateKey). This is the standard format written by
	// openssl pkcs8 and read by OpenSSL, Node and every other PEM
	// implementation out of the box.
	encryptedPrivateKeyHeader = "ENCRYPTED PRIVATE KEY"

	// pkcs8KDFIterations is the PBKDF2-SHA256 iteration count recommended by
	// CNSA 1.0 for 256-bit keys.
	pkcs8KDFIterations = 210000

	// pkcs8KDFSaltSize is the PBKDF2 salt size, in bytes.
	pkcs8KDFSaltSize = 32

	// aesKeySize is the AES key size, in bytes (AES-256).
	aesKeySize = 32

	// aesBlockSize is the AES block size, in bytes: the IV size of the
	// AES-CBC encryption scheme.
	aesBlockSize = 16
)

var (
	// pbes2OID is the OID of the PBES2 encryption scheme container
	// (1.2.840.113549.1.5.13).
	pbes2OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}

	// pbkdf2OID is the OID of the PBKDF2 key derivation function
	// (1.2.840.113549.1.5.12).
	pbkdf2OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	// hmacSHA1OID, hmacSHA256OID, hmacSHA384OID and hmacSHA512OID are the OIDs
	// of the HMAC PRFs PBKDF2 can use (1.2.840.113549.2.7 to 1.2.840.113549.2.11).
	hmacSHA1OID   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	hmacSHA256OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	hmacSHA384OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	hmacSHA512OID = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	// aes128CBCOID, aes192CBCOID and aes256CBCOID are the OIDs of the
	// AES-CBC encryption schemes (2.16.840.1.101.3.4.1.1, .2 and .42).
	aes128CBCOID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 1}
	aes192CBCOID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	aes256CBCOID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// encryptedPrivateKeyInfo is the PKCS#5 v2 structure produced by
// EncryptPrivateKey:
//
//	EncryptedPrivateKeyInfo ::= SEQUENCE {
//	    encryptionAlgorithm AlgorithmIdentifier, -- PBES2
//	    encryptedData       OCTET STRING         -- the encrypted PKCS#8 key
//	}
type encryptedPrivateKeyInfo struct {
	EncryptionAlgorithm pbes2AlgorithmIdentifier
	EncryptedData       []byte
}

// pbes2AlgorithmIdentifier is the AlgorithmIdentifier of the PBES2 container.
type pbes2AlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
	Params    pbes2Params
}

// pbes2Params are the parameters of the PBES2 container: the key derivation
// function and the encryption scheme it feeds.
type pbes2Params struct {
	KDF        pbkdf2AlgorithmIdentifier
	Encryption aesCBCAlgorithmIdentifier
}

// pbkdf2AlgorithmIdentifier is the AlgorithmIdentifier of the PBKDF2 key
// derivation function.
type pbkdf2AlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
	Params    pbkdf2Params
}

// pbkdf2Params are the parameters of the PBKDF2 key derivation function. The
// optional keyLength field is neither written nor parsed: OpenSSL omits it and
// the derived key size is implied by the encryption scheme. An absent PRF
// defaults to HMAC-SHA1 (RFC 8018).
type pbkdf2Params struct {
	Salt           []byte
	IterationCount int
	PRF            pbkdf2PRF `asn1:"optional"`
}

// pbkdf2PRF is the AlgorithmIdentifier of the PBKDF2 PRF. Its parameters are
// NULL, kept raw because they carry no value.
type pbkdf2PRF struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// aesCBCAlgorithmIdentifier is the AlgorithmIdentifier of an AES-CBC
// encryption scheme: the OID of the scheme and the IV.
type aesCBCAlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
	IV        []byte
}

// PrivateKeyGenerator is the type of function that can generate a crypto.PrivateKey.
type PrivateKeyGenerator func() (crypto.PrivateKey, error)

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

// DecryptPrivateKey decrypts the given private key. It supports the encrypted
// PKCS#8 format and the legacy RFC 1423 format (x509.EncryptPEMBlock: MD5 KDF,
// one iteration, no integrity protection); unencrypted blocks are returned
// as-is. Decrypting a legacy block warns through slog at Warn level.
func DecryptPrivateKey(keyBlock *pem.Block, password string) (*pem.Block, error) {

	if keyBlock == nil {
		return nil, errors.New("unable to decrypt private key: nil PEM block")
	}

	if keyBlock.Type == encryptedPrivateKeyHeader {
		return pkcs8Decrypt(keyBlock, password)
	}

	// Legacy blocks keep their original PEM type with Proc-Type/DEK-Info headers, so the encrypted check must come first.
	if !x509.IsEncryptedPEMBlock(keyBlock) { //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
		return keyBlock, nil
	}

	slog.Warn("private key is encrypted with the legacy RFC 1423 format (MD5 KDF, one iteration, no integrity): re-encrypt it with EncryptPrivateKey to upgrade it to the encrypted PKCS#8 format", "type", keyBlock.Type)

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

// EncryptPrivateKey encrypts the given private key in the standard encrypted
// PKCS#8 format (PBES2: PBKDF2-SHA256 with 210000 iterations and a 32-byte
// salt, AES-256-CBC), the format OpenSSL and Node read out of the box. The
// inner key is always marshaled as PKCS#8, so a decrypted block always has
// the "PRIVATE KEY" type whatever the input block type was. Keys already
// encrypted (encrypted PKCS#8 or legacy RFC 1423) are decrypted and
// re-encrypted, so encrypting an existing key upgrades it.
func EncryptPrivateKey(keyBlock *pem.Block, password string) (*pem.Block, error) {

	if keyBlock == nil {
		return nil, errors.New("unable to encrypt private key: nil PEM block")
	}

	if password == "" {
		return nil, errors.New("unable to encrypt private key: empty password")
	}

	switch {

	case keyBlock.Type == encryptedPrivateKeyHeader:
		decrypted, err := pkcs8Decrypt(keyBlock, password)
		if err != nil {
			return nil, fmt.Errorf("unable to re-encrypt existing encrypted private key: %w", err)
		}
		keyBlock = decrypted

	case x509.IsEncryptedPEMBlock(keyBlock): //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
		decrypted, err := x509.DecryptPEMBlock(keyBlock, []byte(password)) //nolint: staticcheck // This is deprecated but Go does not provide any alternative yet
		if err != nil {
			return nil, fmt.Errorf("unable to re-encrypt existing encrypted private key: %w", err)
		}
		keyBlock = &pem.Block{
			Type:  keyBlock.Type,
			Bytes: decrypted,
		}
	}

	key, err := PEMToKey(keyBlock)
	if err != nil {
		return nil, err
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}

	return pkcs8Encrypt(der, password)
}

// EncryptPrivateKeyPEM encrypts the given private key PEM bytes in the
// standard encrypted PKCS#8 format (see EncryptPrivateKey).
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

// pkcs8Encrypt encrypts the given DER PKCS#8 private key in the encrypted
// PKCS#8 format (PBES2) and returns the encrypted PEM block.
func pkcs8Encrypt(der []byte, password string) (*pem.Block, error) {

	salt := make([]byte, pkcs8KDFSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	iv := make([]byte, aesBlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}

	key := pbkdf2.Key([]byte(password), salt, pkcs8KDFIterations, aesKeySize, sha256.New)

	blockCipher, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	padded := pkcs7Pad(der, aesBlockSize)
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blockCipher, iv).CryptBlocks(encrypted, padded)

	info, err := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pbes2AlgorithmIdentifier{
			Algorithm: pbes2OID,
			Params: pbes2Params{
				KDF: pbkdf2AlgorithmIdentifier{
					Algorithm: pbkdf2OID,
					Params: pbkdf2Params{
						Salt:           salt,
						IterationCount: pkcs8KDFIterations,
						PRF: pbkdf2PRF{
							Algorithm:  hmacSHA256OID,
							Parameters: asn1.NullRawValue,
						},
					},
				},
				Encryption: aesCBCAlgorithmIdentifier{
					Algorithm: aes256CBCOID,
					IV:        iv,
				},
			},
		},
		EncryptedData: encrypted,
	})
	if err != nil {
		return nil, err
	}

	return &pem.Block{
		Type:  encryptedPrivateKeyHeader,
		Bytes: info,
	}, nil
}

// pkcs8Decrypt decrypts an encrypted PKCS#8 PEM block (PBES2) and returns the
// decrypted PKCS#8 key block.
func pkcs8Decrypt(keyBlock *pem.Block, password string) (*pem.Block, error) {

	info := &encryptedPrivateKeyInfo{}
	if _, err := asn1.Unmarshal(keyBlock.Bytes, info); err != nil {
		return nil, fmt.Errorf("unable to parse encrypted private key: %w", err)
	}

	if !info.EncryptionAlgorithm.Algorithm.Equal(pbes2OID) {
		return nil, fmt.Errorf("unsupported private key encryption algorithm: %v", info.EncryptionAlgorithm.Algorithm)
	}

	params := info.EncryptionAlgorithm.Params

	if !params.KDF.Algorithm.Equal(pbkdf2OID) {
		return nil, fmt.Errorf("unsupported private key derivation function: %v", params.KDF.Algorithm)
	}

	kdf := params.KDF.Params

	if kdf.IterationCount < 1 {
		return nil, fmt.Errorf("encrypted private key: invalid iteration count: %d", kdf.IterationCount)
	}

	if kdf.IterationCount < pkcs8KDFIterations {
		slog.Warn(fmt.Sprintf("encrypted private key uses %d PBKDF2 iterations, below the CNSA 1.0 recommended %d: re-encrypt it with EncryptPrivateKey to upgrade it", kdf.IterationCount, pkcs8KDFIterations))
	}

	prfHash, err := pbkdf2PRFHash(kdf.PRF.Algorithm)
	if err != nil {
		return nil, err
	}

	keySize, err := aesCBCKeySize(params.Encryption.Algorithm)
	if err != nil {
		return nil, err
	}

	if keySize != aesKeySize {
		slog.Warn(fmt.Sprintf("encrypted private key uses a %d-byte AES key, below the CNSA 1.0 recommended %d bytes: re-encrypt it with EncryptPrivateKey to upgrade it", keySize, aesKeySize))
	}

	iv := params.Encryption.IV
	if len(iv) != aesBlockSize {
		return nil, fmt.Errorf("encrypted private key: invalid IV size: %d bytes", len(iv))
	}

	if len(info.EncryptedData) == 0 || len(info.EncryptedData)%aesBlockSize != 0 {
		return nil, errors.New("encrypted private key: encrypted data is not a multiple of the AES block size")
	}

	key := pbkdf2.Key([]byte(password), kdf.Salt, kdf.IterationCount, keySize, prfHash)

	blockCipher, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	decrypted := make([]byte, len(info.EncryptedData))
	cipher.NewCBCDecrypter(blockCipher, iv).CryptBlocks(decrypted, info.EncryptedData)

	plaintext, err := pkcs7Unpad(decrypted, aesBlockSize)
	if err != nil {
		return nil, errors.New("unable to decrypt encrypted private key: wrong password or corrupted key")
	}

	return &pem.Block{
		Type:  privateKeyHeader,
		Bytes: plaintext,
	}, nil
}

// pbkdf2PRFHash returns the hash function of the PBKDF2 PRF with the given
// OID, warning on the PRFs below SHA-256. An absent PRF defaults to HMAC-SHA1
// (RFC 8018).
func pbkdf2PRFHash(prf asn1.ObjectIdentifier) (func() hash.Hash, error) {

	if len(prf) == 0 {
		slog.Warn("encrypted private key uses the default HMAC-SHA1 PBKDF2 PRF, below the CNSA 1.0 profiles: re-encrypt it with EncryptPrivateKey to upgrade it")
		return sha1.New, nil
	}

	switch {
	case prf.Equal(hmacSHA256OID):
		return sha256.New, nil
	case prf.Equal(hmacSHA384OID):
		return sha512.New384, nil
	case prf.Equal(hmacSHA512OID):
		return sha512.New, nil
	case prf.Equal(hmacSHA1OID):
		slog.Warn("encrypted private key uses the HMAC-SHA1 PBKDF2 PRF, below the CNSA 1.0 profiles: re-encrypt it with EncryptPrivateKey to upgrade it")
		return sha1.New, nil
	default:
		return nil, fmt.Errorf("unsupported PBKDF2 PRF: %v", prf)
	}
}

// aesCBCKeySize returns the AES key size, in bytes, of the given AES-CBC
// encryption scheme OID.
func aesCBCKeySize(algorithm asn1.ObjectIdentifier) (int, error) {

	switch {
	case algorithm.Equal(aes128CBCOID):
		return 16, nil
	case algorithm.Equal(aes192CBCOID):
		return 24, nil
	case algorithm.Equal(aes256CBCOID):
		return 32, nil
	default:
		return 0, fmt.Errorf("unsupported private key encryption scheme: %v", algorithm)
	}
}

// pkcs7Pad pads data to a multiple of blockSize with PKCS#7 padding.
func pkcs7Pad(data []byte, blockSize int) []byte {
	n := blockSize - len(data)%blockSize
	return append(data, bytes.Repeat([]byte{byte(n)}, n)...)
}

// pkcs7Unpad strips PKCS#7 padding from data.
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {

	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded data length")
	}

	n := int(data[len(data)-1])
	if n == 0 || n > blockSize || n > len(data) {
		return nil, errors.New("invalid PKCS#7 padding")
	}

	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return nil, errors.New("invalid PKCS#7 padding")
		}
	}

	return data[:len(data)-n], nil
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
