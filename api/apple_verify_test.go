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
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAppleTransactionVerification(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	issue := func(n int64, parent *x509.Certificate, signer *ecdsa.PrivateKey, oid asn1.ObjectIdentifier) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: fmt.Sprint(n)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: n < 3, KeyUsage: x509.KeyUsageDigitalSignature}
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
	root, rk := issue(1, nil, nil, nil)
	issuer, ik := issue(2, root, rk, asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1})
	leafOID := asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	leaf, key := issue(3, issuer, ik, leafOID)
	pin := fmt.Sprintf("%x", sha256.Sum256(root.Raw))
	encode := base64.RawURLEncoding.EncodeToString
	sign := func(alg, bundle, env string) string {
		t.Helper()
		header, err := json.Marshal(map[string]any{"alg": alg, "x5c": [][]byte{leaf.Raw, issuer.Raw, root.Raw}})
		if err != nil {
			t.Fatal(err)
		}
		payload := fmt.Sprintf(`{"bundleId":%q,"environment":%q,"transactionId":"42","originalTransactionId":"41","productId":"plus.svc.xconnect.plusgo.monthly","appAccountToken":%q,"purchaseDate":%d,"expiresDate":%d,"signedDate":%d,"revocationDate":%d}`, bundle, env, uuid.NewString(), now.UnixMilli()-3, now.UnixMilli()-1, now.UnixMilli(), now.UnixMilli()-2)
		input := encode(header) + "." + encode([]byte(payload))
		hash := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + encode(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	}
	const bundle = "plus.svc.xconnect"
	prod, sandbox := sign("ES256", bundle, "Production"), sign("ES256", bundle, "Sandbox")
	for env, jws := range map[string]string{"Production": prod, "Sandbox": sandbox} {
		tx, err := verifyAppleSignedTransaction(jws, env, pin, now)
		if err != nil || tx.TransactionID != "42" || tx.OriginalTransactionID != "41" || tx.Environment != env || tx.SignedDate != now.UnixMilli() || tx.RevocationDate != tx.SignedDate-2 || tx.PurchaseDate != tx.SignedDate-3 || tx.ExpiresDate != tx.SignedDate-1 {
			t.Fatalf("%s: %+v %v", env, tx, err)
		}
	}
	t.Setenv("APPLE_IAP_ENVIRONMENT", "Production")
	if _, err := verifyAppleTransaction(prod); err == nil {
		t.Fatal("accepted private root")
	}
	reject := func(jws, env string, at time.Time) {
		t.Helper()
		if tx, err := verifyAppleSignedTransaction(jws, env, pin, at); err == nil || tx != (appleTransaction{}) {
			t.Fatal("accepted invalid transaction")
		}
	}
	reject(prod, "Sandbox", now)
	reject(sandbox, "Production", now)
	reject(sign("ES256", bundle, "Xcode"), "Xcode", now)
	reject(sign("ES256", "other", "Production"), "Production", now)
	reject(sign("ES384", bundle, "Production"), "Production", now)
	reject(prod, "Production", now.Add(2*time.Hour))
	tampered := []byte(prod)
	tampered[len(prod)-3] ^= 1
	reject(string(tampered), "Production", now)
	reject("a.b.c", "Production", now)
	leaf, key = issue(4, issuer, ik, nil)
	reject(sign("ES256", bundle, "Production"), "Production", now)
	leaf, key = issue(5, root, rk, leafOID)
	reject(sign("ES256", bundle, "Production"), "Production", now)
	issuer, ik = issue(2, root, rk, nil)
	leaf, key = issue(6, issuer, ik, leafOID)
	reject(sign("ES256", bundle, "Production"), "Production", now)
}
