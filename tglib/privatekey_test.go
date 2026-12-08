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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

// captureWarnings routes the slog Warn records to a slice for the duration of
// the test and restores the previous default logger on cleanup. Each record is
// rendered as its message followed by its key/value attributes.
func captureWarnings(t *testing.T) func() []string {

	t.Helper()

	var warnings []string

	old := slog.Default()

	slog.SetDefault(slog.New(slogHandlerFunc(func(r slog.Record) {

		if r.Level != slog.LevelWarn {
			return
		}

		line := r.Message
		r.Attrs(func(a slog.Attr) bool {
			line += " " + a.Key + "=" + fmt.Sprint(a.Value.Any())
			return true
		})
		warnings = append(warnings, line)
	})))

	t.Cleanup(func() {
		slog.SetDefault(old)
	})

	return func() []string {
		return warnings
	}
}

// slogHandlerFunc adapts a func to slog.Handler, dropping records below Warn.
type slogHandlerFunc func(r slog.Record)

func (f slogHandlerFunc) Enabled(context.Context, slog.Level) bool { return true }

func (f slogHandlerFunc) Handle(_ context.Context, r slog.Record) error {

	f(r)
	return nil
}

func (f slogHandlerFunc) WithAttrs([]slog.Attr) slog.Handler { return f }

func (f slogHandlerFunc) WithGroup(string) slog.Handler { return f }

// requireNoError fails the test on error, for setup code running outside of
// a Convey context.
func requireNoError(t *testing.T, err error) {

	t.Helper()

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// encryptPEMBlockLegacy encrypts the given block with the legacy RFC 1423
// format (x509.EncryptPEMBlock), as produced by tg before the CSA envelope.
func encryptPEMBlockLegacy(t *testing.T, block *pem.Block, password string) *pem.Block {

	t.Helper()

	enc, err := x509.EncryptPEMBlock(rand.Reader, block.Type, block.Bytes, []byte(password), x509.PEMCipherAES256) //nolint: staticcheck // The legacy format is exactly what is being tested
	if err != nil {
		t.Fatalf("EncryptPEMBlock: %v", err)
	}

	return enc
}

func TestPrivateKeyGenerators(t *testing.T) {

	Convey("Given the CNSA private key generators", t, func() {

		Convey("When I generate an ECDSA key", func() {
			key, err := ECPrivateKeyGenerator()

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the key should be on curve P-384", func() {
				ecKey, ok := key.(*ecdsa.PrivateKey)
				So(ok, ShouldBeTrue)
				So(ecKey.Curve.Params().BitSize, ShouldEqual, 384)
			})
		})

		Convey("When I generate an ECDSA key for a legacy curve", func() {
			key, err := ECPrivateKeyGeneratorForCurve(elliptic.P256())()

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the key should be on curve P-256", func() {
				ecKey, ok := key.(*ecdsa.PrivateKey)
				So(ok, ShouldBeTrue)
				So(ecKey.Curve.Params().BitSize, ShouldEqual, 256)
			})
		})

		Convey("When I generate a RSA key", func() {
			key, err := RSAPrivateKeyGenerator()

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the key should be 3072 bits", func() {
				rsaKey, ok := key.(*rsa.PrivateKey)
				So(ok, ShouldBeTrue)
				So(rsaKey.N.BitLen(), ShouldEqual, 3072)
			})
		})

		Convey("When I generate a RSA key for legacy bits", func() {
			key, err := RSAPrivateKeyGeneratorForBits(2048)()

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the key should be 2048 bits", func() {
				rsaKey, ok := key.(*rsa.PrivateKey)
				So(ok, ShouldBeTrue)
				So(rsaKey.N.BitLen(), ShouldEqual, 2048)
			})
		})
	})
}

func TestEncryptDecryptPrivateKey(t *testing.T) {

	Convey("Given an ECDSA private key", t, func() {

		key, err := ECPrivateKeyGenerator()
		So(err, ShouldBeNil)

		block, err := KeyToPEM(key)
		So(err, ShouldBeNil)

		Convey("When I encrypt it with the CSA envelope", func() {
			enc, err := EncryptPrivateKey(block, "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the block should carry the CSA header", func() {
				So(enc.Type, ShouldEqual, csencryptedPrivateKeyHeader)
			})

			Convey("When I decrypt it with the right password", func() {
				dec, err := DecryptPrivateKey(enc, "secret")

				Convey("Then err should be nil", func() {
					So(err, ShouldBeNil)
				})

				Convey("Then the original block type should be restored", func() {
					So(dec.Type, ShouldEqual, ecPrivateKeyHeader)
				})

				Convey("Then the decrypted key should equal the original key", func() {
					decKey, err := PEMToKey(dec)
					So(err, ShouldBeNil)

					decEC, ok := decKey.(*ecdsa.PrivateKey)
					So(ok, ShouldBeTrue)
					So(decEC.D.Cmp(key.(*ecdsa.PrivateKey).D), ShouldEqual, 0)
				})
			})

			Convey("When I decrypt it with the wrong password", func() {
				_, err := DecryptPrivateKey(enc, "not-secret")

				Convey("Then err should not be nil", func() {
					So(err, ShouldNotBeNil)
				})
			})

			Convey("When I encrypt it again with the same password", func() {
				reEnc, err := EncryptPrivateKey(enc, "secret")

				Convey("Then err should be nil", func() {
					So(err, ShouldBeNil)
				})

				Convey("Then it should still be CSA encrypted", func() {
					So(reEnc.Type, ShouldEqual, csencryptedPrivateKeyHeader)
				})

				Convey("When I decrypt the re-encrypted key", func() {
					dec, err := DecryptPrivateKey(reEnc, "secret")

					Convey("Then err should be nil", func() {
						So(err, ShouldBeNil)
					})

					Convey("Then the original key should be recovered", func() {
						decKey, err := PEMToKey(dec)
						So(err, ShouldBeNil)
						So(decKey.(*ecdsa.PrivateKey).D.Cmp(key.(*ecdsa.PrivateKey).D), ShouldEqual, 0)
					})
				})
			})

			Convey("When I encrypt it again with the wrong password", func() {
				_, err := EncryptPrivateKey(enc, "not-secret")

				Convey("Then err should not be nil", func() {
					// Re-encrypting a CSA block decrypts it first, so the
					// wrong password must be reported.
					So(err, ShouldNotBeNil)
				})
			})
		})

		Convey("When I encrypt it through the PEM bytes API", func() {
			enc, err := EncryptPrivateKeyPEM(pem.EncodeToMemory(block), "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("When I decrypt it through the PEM bytes API", func() {
				dec, err := DecryptPrivateKeyPEM(pem.EncodeToMemory(enc), "secret")

				Convey("Then err should be nil", func() {
					So(err, ShouldBeNil)
				})

				Convey("Then the key should parse", func() {
					_, err := PEMToKey(dec)
					So(err, ShouldBeNil)
				})
			})
		})
	})

	Convey("Given a RSA private key", t, func() {

		key, err := RSAPrivateKeyGenerator()
		So(err, ShouldBeNil)

		block, err := KeyToPEM(key)
		So(err, ShouldBeNil)

		Convey("When I encrypt and decrypt it with the CSA envelope", func() {
			enc, err := EncryptPrivateKey(block, "secret")
			So(err, ShouldBeNil)

			dec, err := DecryptPrivateKey(enc, "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the RSA block type should be restored", func() {
				So(dec.Type, ShouldEqual, rsaPrivateKeyHeader)
			})

			Convey("Then the decrypted key should equal the original key", func() {
				decKey, err := PEMToKey(dec)
				So(err, ShouldBeNil)

				decRSA, ok := decKey.(*rsa.PrivateKey)
				So(ok, ShouldBeTrue)
				So(decRSA.N.Cmp(key.(*rsa.PrivateKey).N), ShouldEqual, 0)
			})
		})
	})

	Convey("Given a PKCS8 private key", t, func() {

		key, err := ECPrivateKeyGenerator()
		So(err, ShouldBeNil)

		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		So(err, ShouldBeNil)

		block := &pem.Block{
			Type:  privateKeyHeader,
			Bytes: pkcs8,
		}

		Convey("When I encrypt and decrypt it with the CSA envelope", func() {
			enc, err := EncryptPrivateKey(block, "secret")
			So(err, ShouldBeNil)

			dec, err := DecryptPrivateKey(enc, "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the PKCS8 block type should be restored", func() {
				So(dec.Type, ShouldEqual, privateKeyHeader)
			})

			Convey("Then the decrypted key should parse", func() {
				_, err := PEMToKey(dec)
				So(err, ShouldBeNil)
			})
		})
	})
}

func TestDecryptPrivateKeyLegacy(t *testing.T) {

	key, err := ECPrivateKeyGenerator()
	requireNoError(t, err)

	block, err := KeyToPEM(key)
	requireNoError(t, err)

	legacy := encryptPEMBlockLegacy(t, block, "secret")

	Convey("Given a private key encrypted with the legacy RFC 1423 format", t, func() {

		Convey("When I decrypt it", func() {
			getWarnings := captureWarnings(t)

			dec, err := DecryptPrivateKey(legacy, "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the block type should be preserved", func() {
				So(dec.Type, ShouldEqual, ecPrivateKeyHeader)
			})

			Convey("Then the decrypted key should parse", func() {
				decKey, err := PEMToKey(dec)
				So(err, ShouldBeNil)
				So(decKey.(*ecdsa.PrivateKey).D.Cmp(key.(*ecdsa.PrivateKey).D), ShouldEqual, 0)
			})

			Convey("Then a legacy format warning should have been issued", func() {
				warnings := getWarnings()
				So(len(warnings), ShouldEqual, 1)
				So(warnings[0], ShouldContainSubstring, "RFC 1423")
			})
		})

		Convey("When I encrypt it again with the same password", func() {
			enc, err := EncryptPrivateKey(legacy, "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then it should be upgraded to the CSA format", func() {
				So(enc.Type, ShouldEqual, csencryptedPrivateKeyHeader)
			})

			Convey("When I decrypt the upgraded key", func() {
				dec, err := DecryptPrivateKey(enc, "secret")

				Convey("Then err should be nil", func() {
					So(err, ShouldBeNil)
				})

				Convey("Then the original key should be recovered", func() {
					decKey, err := PEMToKey(dec)
					So(err, ShouldBeNil)
					So(decKey.(*ecdsa.PrivateKey).D.Cmp(key.(*ecdsa.PrivateKey).D), ShouldEqual, 0)
				})
			})
		})
	})
}

func TestDecryptPrivateKeyTampered(t *testing.T) {

	key, err := ECPrivateKeyGenerator()
	requireNoError(t, err)

	block, err := KeyToPEM(key)
	requireNoError(t, err)

	enc, err := EncryptPrivateKey(block, "secret")
	requireNoError(t, err)

	Convey("Given a CSA encrypted private key", t, func() {

		Convey("When a byte of the KDF salt is flipped", func() {
			tampered := *enc
			tampered.Bytes = make([]byte, len(enc.Bytes))
			copy(tampered.Bytes, enc.Bytes)
			// The salt sits right after the SEQUENCE, version and KDF OID
			// headers of the envelope: SEQUENCE(2) + version(3) + OID(11) +
			// OCTET STRING header(2).
			tampered.Bytes[20] ^= 0xFF

			_, err := DecryptPrivateKey(&tampered, "secret")

			Convey("Then err should not be nil", func() {
				// The salt is part of the authenticated header, so the GCM
				// tag check must fail even though the password is correct.
				So(err, ShouldNotBeNil)
			})
		})
	})
}

func TestEncryptDecryptPrivateKeyErrors(t *testing.T) {

	Convey("Given nil and garbage PEM blocks", t, func() {

		Convey("When I decrypt a nil block", func() {
			_, err := DecryptPrivateKey(nil, "secret")
			So(err, ShouldNotBeNil)
		})

		Convey("When I encrypt a nil block", func() {
			_, err := EncryptPrivateKey(nil, "secret")
			So(err, ShouldNotBeNil)
		})

		Convey("When I encrypt with an empty password", func() {
			key, err := ECPrivateKeyGenerator()
			So(err, ShouldBeNil)

			block, err := KeyToPEM(key)
			So(err, ShouldBeNil)

			_, err = EncryptPrivateKey(block, "")
			So(err, ShouldNotBeNil)
		})

		Convey("When I decrypt garbage PEM bytes", func() {
			_, err := DecryptPrivateKeyPEM([]byte("not a pem"), "secret")
			So(err, ShouldNotBeNil)
		})

		Convey("When I encrypt garbage PEM bytes", func() {
			_, err := EncryptPrivateKeyPEM([]byte("not a pem"), "secret")
			So(err, ShouldNotBeNil)
		})
	})
}

func TestReadCertificatesCSA(t *testing.T) {

	certBlock, keyBlock, err := Issue(pkix.Name{CommonName: "csa-test"})
	requireNoError(t, err)

	certPEM := pem.EncodeToMemory(certBlock)

	encKey, err := EncryptPrivateKey(keyBlock, "secret")
	requireNoError(t, err)
	encKeyPEM := pem.EncodeToMemory(encKey)

	Convey("Given a certificate and a CSA encrypted private key", t, func() {

		Convey("When I read them with the right password", func() {
			certs, key, err := ReadCertificates(certPEM, encKeyPEM, "secret")

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the certificate should be readable", func() {
				So(len(certs), ShouldEqual, 1)
				So(certs[0].Subject.CommonName, ShouldEqual, "csa-test")
			})

			Convey("Then the key should be readable", func() {
				So(key, ShouldNotBeNil)
				_, ok := key.(*ecdsa.PrivateKey)
				So(ok, ShouldBeTrue)
			})
		})

		Convey("When I read them with the wrong password", func() {
			_, _, err := ReadCertificates(certPEM, encKeyPEM, "not-secret")

			Convey("Then err should not be nil", func() {
				So(err, ShouldNotBeNil)
			})
		})
	})
}

func TestCheckPrivateKeyCNSA(t *testing.T) {

	Convey("Given the CNSA private key checks", t, func() {

		getWarnings := captureWarnings(t)

		p256, err := ECPrivateKeyGeneratorForCurve(elliptic.P256())()
		So(err, ShouldBeNil)

		p384, err := ECPrivateKeyGenerator()
		So(err, ShouldBeNil)

		rsa2048, err := RSAPrivateKeyGeneratorForBits(2048)()
		So(err, ShouldBeNil)

		rsa3072, err := RSAPrivateKeyGenerator()
		So(err, ShouldBeNil)

		Convey("When the keys are checked", func() {
			CheckPrivateKeyCNSA(p256)
			CheckPrivateKeyCNSA(p384)
			CheckPrivateKeyCNSA(rsa2048)
			CheckPrivateKeyCNSA(rsa3072)

			Convey("Then only the weak keys should warn", func() {
				warnings := getWarnings()
				So(len(warnings), ShouldEqual, 2)
				So(warnings[0], ShouldContainSubstring, "P-256")
				So(warnings[1], ShouldContainSubstring, "2048 bits")
			})
		})
	})
}

func TestSignatureCNSAWarning(t *testing.T) {

	Convey("Given the CNSA signature algorithm check", t, func() {

		approved := []x509.SignatureAlgorithm{
			x509.ECDSAWithSHA384,
			x509.ECDSAWithSHA512,
			x509.SHA384WithRSA,
			x509.SHA512WithRSA,
		}

		weak := []x509.SignatureAlgorithm{
			x509.ECDSAWithSHA256,
			x509.ECDSAWithSHA1,
			x509.SHA256WithRSA,
			x509.SHA1WithRSA,
		}

		for _, alg := range approved {
			Convey(fmt.Sprintf("Then %s should be approved", alg), func() {
				So(signatureCNSAApproved(alg), ShouldBeTrue)
			})
		}

		for _, alg := range weak {
			Convey(fmt.Sprintf("Then %s should be weak", alg), func() {
				So(signatureCNSAApproved(alg), ShouldBeFalse)
			})
		}
	})
}

func TestCheckSignersCNSA(t *testing.T) {

	// A P-256 CA: below the CNSA profiles on both key and signature algorithm.
	caPriv, err := ECPrivateKeyGeneratorForCurve(elliptic.P256())()
	requireNoError(t, err)

	caKey, ok := caPriv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected an ECDSA private key, got %T", caPriv)
	}

	caCSR := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "weak-ca"},
		PublicKeyAlgorithm: x509.ECDSA,
		PublicKey:          caKey.Public(),
	}

	caBlock, _, err := Sign(caCSR, nil, caKey, OptIssueTypeCA(), OptIssueSignatureAlgorithm(x509.ECDSAWithSHA256))
	requireNoError(t, err)

	caPEM := pem.EncodeToMemory(caBlock)

	caCert, err := ParseCertificate(caPEM)
	requireNoError(t, err)

	// A P-256 leaf signed with ECDSA-SHA256.
	leafPriv, err := ECPrivateKeyGeneratorForCurve(elliptic.P256())()
	requireNoError(t, err)

	leafKey, ok := leafPriv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected an ECDSA private key, got %T", leafPriv)
	}

	leafCSR := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "weak-leaf"},
		PublicKeyAlgorithm: x509.ECDSA,
		PublicKey:          leafKey.Public(),
	}

	weakLeafBlock, _, err := Sign(leafCSR, caCert, caKey, OptIssueSignatureAlgorithm(x509.ECDSAWithSHA256))
	requireNoError(t, err)

	weakLeafPEM := pem.EncodeToMemory(weakLeafBlock)

	// A CNSA-compliant CA, used to sign the same weak leaf.
	goodCertBlock, goodKeyBlock, err := Issue(pkix.Name{CommonName: "good-ca"}, OptIssueTypeCA())
	requireNoError(t, err)

	goodCertPEM := pem.EncodeToMemory(goodCertBlock)

	goodCert, err := ParseCertificate(goodCertPEM)
	requireNoError(t, err)

	goodKey, err := PEMToKey(goodKeyBlock)
	requireNoError(t, err)

	goodLeafBlock, _, err := Sign(leafCSR, goodCert, goodKey, OptIssueSignatureAlgorithm(x509.ECDSAWithSHA256))
	requireNoError(t, err)

	goodLeafPEM := pem.EncodeToMemory(goodLeafBlock)

	Convey("Given a weak leaf signed by a weak CA", t, func() {

		getWarnings := captureWarnings(t)

		Convey("When I verify the leaf", func() {
			err := Verify(caPEM, weakLeafPEM, nil)

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then the leaf and the CA should each warn about their key and their signature algorithm", func() {
				warnings := getWarnings()
				So(len(warnings), ShouldEqual, 4)
				So(warnings[0], ShouldContainSubstring, "weak-leaf")
				So(warnings[1], ShouldContainSubstring, "weak-leaf")
				So(warnings[2], ShouldContainSubstring, "weak-ca")
				So(warnings[3], ShouldContainSubstring, "weak-ca")
			})
		})
	})

	Convey("Given a weak leaf signed by a CNSA-compliant CA", t, func() {

		getWarnings := captureWarnings(t)

		Convey("When I verify the leaf", func() {
			err := Verify(goodCertPEM, goodLeafPEM, nil)

			Convey("Then err should be nil", func() {
				So(err, ShouldBeNil)
			})

			Convey("Then only the leaf should warn", func() {
				warnings := getWarnings()
				So(len(warnings), ShouldEqual, 2)
				So(warnings[0], ShouldContainSubstring, "weak-leaf")
				So(warnings[1], ShouldContainSubstring, "weak-leaf")
			})
		})
	})
}
