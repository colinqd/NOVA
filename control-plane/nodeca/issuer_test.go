package nodeca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func testIssuer(t *testing.T) (*Issuer, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "NOVA TEST CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	ca, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	i, err := New(key, ca, DefaultMaxLifetime)
	if err != nil { t.Fatal(err) }
	return i, ca
}

func testCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, key)
	if err != nil { t.Fatal(err) }
	return der
}

func TestIssueNodeCertificateProfile(t *testing.T) {
	i, ca := testIssuer(t)
	nodeID := "01234567-89ab-cdef-0123-456789abcdef"
	der, err := i.Issue(nodeID, testCSR(t), time.Hour)
	if err != nil { t.Fatal(err) }
	cert, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil { t.Fatal(err) }
	got, err := NodeIDFromCertificate(cert)
	if err != nil { t.Fatal(err) }
	if got != nodeID { t.Fatalf("node ID = %q, want %q", got, nodeID) }
	if cert.Subject.String() != "" { t.Fatalf("unexpected subject PII: %q", cert.Subject.String()) }
	if len(cert.DNSNames) != 0 || len(cert.EmailAddresses) != 0 || len(cert.IPAddresses) != 0 { t.Fatal("unexpected DNS/email/IP SAN") }
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature { t.Fatal("unexpected certificate key usage") }
}

func TestIssueRejectsInvalidInputs(t *testing.T) {
	i, _ := testIssuer(t)
	csr := testCSR(t)
	cases := []struct { name, id string; der []byte; ttl time.Duration }{
		{"bad node id", "Node-1", csr, time.Hour},
		{"empty csr", "01234567-89ab-cdef-0123-456789abcdef", nil, time.Hour},
		{"oversized csr", "01234567-89ab-cdef-0123-456789abcdef", make([]byte, MaxCSRSize+1), time.Hour},
		{"zero ttl", "01234567-89ab-cdef-0123-456789abcdef", csr, 0},
		{"excess ttl", "01234567-89ab-cdef-0123-456789abcdef", csr, 25 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := i.Issue(tc.id, tc.der, tc.ttl); err == nil { t.Fatal("expected rejection") }
		})
	}
}

func TestNewRejectsSignerMismatch(t *testing.T) {
	_, ca := testIssuer(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	if _, err := New(other, ca, DefaultMaxLifetime); err == nil { t.Fatal("expected signer mismatch rejection") }
}
