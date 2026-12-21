package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

type testAppleSigner struct {
	now    time.Time
	root   *x509.Certificate
	rk     *ecdsa.PrivateKey
	issuer *x509.Certificate
	ik     *ecdsa.PrivateKey
	leaf   *x509.Certificate
	key    *ecdsa.PrivateKey
	pin    string
}

func newTestAppleSigner(t *testing.T, now time.Time) *testAppleSigner {
	t.Helper()
	s := &testAppleSigner{now: now}
	s.root, s.rk = s.issue(t, 1, nil, nil, nil)
	s.issuer, s.ik = s.issue(t, 2, s.root, s.rk, asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1})
	s.leaf, s.key = s.issue(t, 3, s.issuer, s.ik, asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1})
	s.pin = fmt.Sprintf("%x", sha256.Sum256(s.root.Raw))
	return s
}

func (s *testAppleSigner) issue(t *testing.T, n int64, parent *x509.Certificate, signer *ecdsa.PrivateKey, oid asn1.ObjectIdentifier) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber:          big.NewInt(n),
		Subject:               pkix.Name{CommonName: fmt.Sprint(n)},
		NotBefore:             s.now.Add(-time.Hour),
		NotAfter:              s.now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  n < 3,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if c.IsCA {
		c.KeyUsage |= x509.KeyUsageCertSign
	}
	if oid != nil {
		c.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{5, 0}}}
	}
	if parent == nil {
		parent, signer = c, key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func (s *testAppleSigner) signPayload(t *testing.T, alg string, payload []byte) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(map[string]any{"alg": alg, "x5c": [][]byte{s.leaf.Raw, s.issuer.Raw, s.root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	input := encode(header) + "." + encode(payload)
	hash := sha256.Sum256([]byte(input))
	r, sigS, err := ecdsa.Sign(rand.Reader, s.key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encode(append(r.FillBytes(make([]byte, 32)), sigS.FillBytes(make([]byte, 32))...))
}

func (s *testAppleSigner) signTx(t *testing.T, alg, bundle, env string) string {
	t.Helper()
	payload := fmt.Sprintf(`{"bundleId":%q,"environment":%q,"transactionId":"42","originalTransactionId":"41","productId":"plus.svc.xconnect.plusgo.monthly","appAccountToken":%q,"purchaseDate":%d,"expiresDate":%d,"signedDate":%d,"revocationDate":%d}`, bundle, env, uuid.NewString(), s.now.UnixMilli()-3, s.now.UnixMilli()-1, s.now.UnixMilli(), s.now.UnixMilli()-2)
	return s.signPayload(t, alg, []byte(payload))
}

func TestAllowedAppleEnvironments(t *testing.T) {
	t.Run("unset defaults to Production only", func(t *testing.T) {
		orig, had := os.LookupEnv("APPLE_IAP_ENVIRONMENT")
		if err := os.Unsetenv("APPLE_IAP_ENVIRONMENT"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv("APPLE_IAP_ENVIRONMENT", orig)
			} else {
				_ = os.Unsetenv("APPLE_IAP_ENVIRONMENT")
			}
		})
		allowed, err := allowedAppleEnvironments()
		if err != nil || !allowed["Production"] || allowed["Sandbox"] || len(allowed) != 1 {
			t.Fatalf("unexpected allowed=%v err=%v", allowed, err)
		}
	})

	for _, tc := range []struct {
		name string
		val  string
		want map[string]bool
	}{
		{"production", "Production", map[string]bool{"Production": true}},
		{"sandbox", "Sandbox", map[string]bool{"Sandbox": true}},
		{"both", "Production,Sandbox", map[string]bool{"Production": true, "Sandbox": true}},
		{"both trimmed", " Sandbox , Production ", map[string]bool{"Production": true, "Sandbox": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APPLE_IAP_ENVIRONMENT", tc.val)
			got, err := allowedAppleEnvironments()
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("got=%v err=%v want=%v", got, err, tc.want)
			}
			for k, v := range tc.want {
				if got[k] != v {
					t.Fatalf("got[%s]=%v want=%v", k, got[k], v)
				}
			}
		})
	}

	for _, bad := range []string{"", ",", " ", "Xcode", "Production,Xcode", "Production,", "Production, ", "production"} {
		t.Run("invalid:"+bad, func(t *testing.T) {
			t.Setenv("APPLE_IAP_ENVIRONMENT", bad)
			if got, err := allowedAppleEnvironments(); err == nil || got != nil {
				t.Fatalf("expected error for %q, got=%v err=%v", bad, got, err)
			}
		})
	}
}

func TestAppleTransactionVerification(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s := newTestAppleSigner(t, now)
	leafOID := asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	const bundle = "plus.svc.xconnect"
	prod, sandbox := s.signTx(t, "ES256", bundle, "Production"), s.signTx(t, "ES256", bundle, "Sandbox")

	// Default unset APPLE_IAP_ENVIRONMENT allows Production and rejects Sandbox.
	orig, had := os.LookupEnv("APPLE_IAP_ENVIRONMENT")
	if err := os.Unsetenv("APPLE_IAP_ENVIRONMENT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("APPLE_IAP_ENVIRONMENT", orig)
		} else {
			_ = os.Unsetenv("APPLE_IAP_ENVIRONMENT")
		}
	})
	defaultAllowed, err := allowedAppleEnvironments()
	if err != nil {
		t.Fatal(err)
	}
	if tx, err := verifyAppleSignedTransaction(prod, defaultAllowed, s.pin, now); err != nil || tx.Environment != "Production" {
		t.Fatalf("default env should accept Production: %+v %v", tx, err)
	}
	if tx, err := verifyAppleSignedTransaction(sandbox, defaultAllowed, s.pin, now); err == nil || tx != (appleTransaction{}) {
		t.Fatal("default env should reject Sandbox")
	}

	// Production,Sandbox allowlist accepts both and rejects unknown environments.
	t.Setenv("APPLE_IAP_ENVIRONMENT", "Production,Sandbox")
	bothAllowed, err := allowedAppleEnvironments()
	if err != nil {
		t.Fatal(err)
	}
	for env, jws := range map[string]string{"Production": prod, "Sandbox": sandbox} {
		tx, err := verifyAppleSignedTransaction(jws, bothAllowed, s.pin, now)
		if err != nil || tx.TransactionID != "42" || tx.OriginalTransactionID != "41" || tx.Environment != env || tx.SignedDate != now.UnixMilli() || tx.RevocationDate != tx.SignedDate-2 || tx.PurchaseDate != tx.SignedDate-3 || tx.ExpiresDate != tx.SignedDate-1 {
			t.Fatalf("%s: %+v %v", env, tx, err)
		}
	}
	if _, err := verifyAppleSignedTransaction(s.signTx(t, "ES256", bundle, "Xcode"), bothAllowed, s.pin, now); err == nil {
		t.Fatal("accepted unknown environment")
	}

	// verifyAppleTransaction enforces pinned Apple Root G3 and rejects invalid env config.
	t.Setenv("APPLE_IAP_ENVIRONMENT", "Production")
	if _, err := verifyAppleTransaction(prod); err == nil {
		t.Fatal("accepted private root")
	}
	for _, bad := range []string{"Production,Xcode", "", ","} {
		t.Setenv("APPLE_IAP_ENVIRONMENT", bad)
		if _, err := verifyAppleTransaction(prod); err == nil {
			t.Fatalf("accepted transaction with invalid env %q", bad)
		}
	}

	reject := func(jws string, allowed map[string]bool, at time.Time) {
		t.Helper()
		if tx, err := verifyAppleSignedTransaction(jws, allowed, s.pin, at); err == nil || tx != (appleTransaction{}) {
			t.Fatal("accepted invalid transaction")
		}
	}
	prodOnly := map[string]bool{"Production": true}
	sandboxOnly := map[string]bool{"Sandbox": true}
	reject(prod, sandboxOnly, now)
	reject(sandbox, prodOnly, now)
	reject(s.signTx(t, "ES256", bundle, "Xcode"), map[string]bool{"Xcode": true}, now)
	reject(s.signTx(t, "ES256", "other", "Production"), prodOnly, now)
	reject(s.signTx(t, "ES384", bundle, "Production"), prodOnly, now)
	reject(prod, prodOnly, now.Add(2*time.Hour))
	tampered := []byte(prod)
	tampered[len(prod)-3] ^= 1
	reject(string(tampered), prodOnly, now)
	reject("a.b.c", prodOnly, now)
	s.leaf, s.key = s.issue(t, 4, s.issuer, s.ik, nil)
	reject(s.signTx(t, "ES256", bundle, "Production"), prodOnly, now)
	s.leaf, s.key = s.issue(t, 5, s.root, s.rk, leafOID)
	reject(s.signTx(t, "ES256", bundle, "Production"), prodOnly, now)
	s.issuer, s.ik = s.issue(t, 2, s.root, s.rk, nil)
	s.leaf, s.key = s.issue(t, 6, s.issuer, s.ik, leafOID)
	reject(s.signTx(t, "ES256", bundle, "Production"), prodOnly, now)
}
