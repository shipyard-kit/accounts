package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
)

type appleTransaction struct {
	TransactionID         string `json:"transactionId"`
	OriginalTransactionID string `json:"originalTransactionId"`
	ProductID             string `json:"productId"`
	AppAccountToken       string `json:"appAccountToken"`
	Environment           string `json:"environment"`
	PurchaseDate          int64  `json:"purchaseDate"`
	ExpiresDate           int64  `json:"expiresDate"`
	RevocationDate        int64  `json:"revocationDate"`
	SignedDate            int64  `json:"signedDate"`
	Price                 int64  `json:"price"`
	Currency              string `json:"currency"`
}

// SHA-256 of https://www.apple.com/certificateauthority/AppleRootCA-G3.cer
const appleRootG3 = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
const appleLeafPurpose = "1.2.840.113635.100.6.11.1"
const appleWWDRPurpose = "1.2.840.113635.100.6.2.1"

func allowedAppleEnvironments() (map[string]bool, error) {
	raw, ok := os.LookupEnv("APPLE_IAP_ENVIRONMENT")
	if !ok {
		return map[string]bool{"Production": true}, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) == 0 {
		return nil, errors.New("invalid APPLE_IAP_ENVIRONMENT")
	}
	allowed := make(map[string]bool, len(parts))
	for _, part := range parts {
		env := strings.TrimSpace(part)
		if env != "Production" && env != "Sandbox" {
			return nil, errors.New("invalid APPLE_IAP_ENVIRONMENT")
		}
		allowed[env] = true
	}
	if len(allowed) == 0 {
		return nil, errors.New("invalid APPLE_IAP_ENVIRONMENT")
	}
	return allowed, nil
}

func verifyAppleTransaction(jws string) (appleTransaction, error) {
	allowed, err := allowedAppleEnvironments()
	if err != nil {
		return appleTransaction{}, err
	}
	return verifyAppleSignedTransaction(jws, allowed, appleRootG3, time.Now())
}

func appleHasPurpose(cert *x509.Certificate, purpose string) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.String() == purpose {
			return true
		}
	}
	return false
}

func verifyAppleSignedTransaction(jws string, allowed map[string]bool, pin string, now time.Time) (appleTransaction, error) {
	var zero appleTransaction
	invalid := errors.New("invalid Apple transaction")
	payload, err := verifyAppleEnvelope(jws, pin, now)
	if err != nil {
		return zero, err
	}
	var claims struct {
		appleTransaction
		BundleID string `json:"bundleId"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.BundleID != "plus.svc.xconnect" || (claims.Environment != "Production" && claims.Environment != "Sandbox") || !allowed[claims.Environment] {
		return zero, invalid
	}
	tx := claims.appleTransaction
	token, err := uuid.Parse(tx.AppAccountToken)
	if err != nil || token == uuid.Nil || !strings.EqualFold(token.String(), tx.AppAccountToken) || tx.TransactionID == "" || tx.OriginalTransactionID == "" || tx.ProductID == "" || tx.PurchaseDate <= 0 || tx.PurchaseDate > tx.SignedDate || tx.ExpiresDate <= tx.PurchaseDate || tx.RevocationDate < 0 || tx.SignedDate <= 0 || tx.SignedDate > now.Add(5*time.Minute).UnixMilli() {
		return zero, invalid
	}
	// Expired and revoked transactions must still reach entitlement reconciliation.
	return tx, nil
}

func verifyAppleEnvelope(jws, pin string, now time.Time) ([]byte, error) {
	var zero []byte
	invalid := errors.New("invalid Apple transaction")
	if len(jws) > 65536 || strings.ContainsAny(jws, "\r\n") {
		return zero, invalid
	}
	parts := strings.SplitN(jws, ".", 3)
	if len(parts) != 3 {
		return zero, invalid
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	header, err := decode(parts[0])
	var h struct {
		Alg   string          `json:"alg"`
		Chain []string        `json:"x5c"`
		Crit  json.RawMessage `json:"crit"`
		B64   json.RawMessage `json:"b64"`
	}
	if err != nil || json.Unmarshal(header, &h) != nil || h.Alg != "ES256" || len(h.Chain) != 3 || h.Crit != nil || h.B64 != nil {
		return zero, invalid
	}
	var chain [3]*x509.Certificate
	for i, s := range h.Chain {
		der, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil {
			return zero, invalid
		}
		chain[i], err = x509.ParseCertificate(der)
		if err != nil {
			return zero, invalid
		}
	}
	leaf, issuer, root := chain[0], chain[1], chain[2]
	hash := sha256.Sum256(root.Raw)
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if hex.EncodeToString(hash[:]) != pin || !ok || key.Curve != elliptic.P256() || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || !appleHasPurpose(leaf, appleLeafPurpose) || !appleHasPurpose(issuer, appleWWDRPurpose) {
		return zero, errors.New("untrusted Apple signing certificate")
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	intermediates.AddCert(issuer)
	// Apple-specific purpose extensions above replace Go's default TLS server EKU.
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(paths) != 1 || len(paths[0]) != 3 {
		return zero, errors.New("invalid Apple certificate chain")
	}
	sig, err := decode(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || len(sig) != 64 || !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return zero, errors.New("invalid Apple transaction signature")
	}
	return decode(parts[1])
}
