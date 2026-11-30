// Package nodeca issues narrowly-scoped NOVA node client certificates.
// Production callers must supply a signer backed by an approved KMS/HSM or
// external signing service. This package never generates or persists CA keys.
package nodeca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	MaxCSRSize         = 16 * 1024
	DefaultMaxLifetime = 24 * time.Hour
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var (
	ErrInvalidNodeID = errors.New("nodeca: invalid node ID")
	ErrInvalidCSR    = errors.New("nodeca: invalid certificate signing request")
	ErrInvalidTTL    = errors.New("nodeca: invalid certificate lifetime")
)

// Issuer signs node-only certificates. Signer must correspond to the public
// key in CACertificate; it should be an HSM/KMS-backed crypto.Signer in prod.
type Issuer struct {
	Signer        crypto.Signer
	CACertificate *x509.Certificate
	MaxLifetime   time.Duration
	Now           func() time.Time
}

// New validates the CA certificate and signer binding before accepting work.
func New(signer crypto.Signer, ca *x509.Certificate, maxLifetime time.Duration) (*Issuer, error) {
	if signer == nil || ca == nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("nodeca: signer and CA certificate with cert-sign usage are required")
	}
	if maxLifetime <= 0 || maxLifetime > DefaultMaxLifetime {
		return nil, fmt.Errorf("nodeca: max lifetime must be in (0, %s]", DefaultMaxLifetime)
	}
	if !samePublicKey(signer.Public(), ca.PublicKey) {
		return nil, errors.New("nodeca: signer does not match CA certificate public key")
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("nodeca: CA signer must use ECDSA P-256")
	}
	return &Issuer{Signer: signer, CACertificate: ca, MaxLifetime: maxLifetime, Now: time.Now}, nil
}

// Issue validates a node CSR and returns a DER-encoded client certificate.
// The caller is responsible for atomically consuming the enrollment grant and
// durably recording the issued certificate before activating the node.
func (i *Issuer) Issue(nodeID string, csrDER []byte, lifetime time.Duration) ([]byte, error) {
	if i == nil || i.Signer == nil || i.CACertificate == nil || i.Now == nil {
		return nil, errors.New("nodeca: issuer is not initialized")
	}
	if !uuidPattern.MatchString(nodeID) {
		return nil, ErrInvalidNodeID
	}
	if len(csrDER) == 0 || len(csrDER) > MaxCSRSize {
		return nil, ErrInvalidCSR
	}
	if lifetime <= 0 || lifetime > i.MaxLifetime {
		return nil, ErrInvalidTTL
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrInvalidCSR
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: only ECDSA P-256 keys are accepted", ErrInvalidCSR)
	}

	now := i.Now().UTC()
	if now.Before(i.CACertificate.NotBefore) || !now.Before(i.CACertificate.NotAfter) {
		return nil, errors.New("nodeca: CA certificate is not currently valid")
	}
	notBefore := now.Add(-time.Minute)
	if notBefore.Before(i.CACertificate.NotBefore) {
		notBefore = i.CACertificate.NotBefore
	}
	notAfter := now.Add(lifetime)
	if notAfter.After(i.CACertificate.NotAfter) {
		notAfter = i.CACertificate.NotAfter
	}
	if !notAfter.After(now) {
		return nil, errors.New("nodeca: CA certificate expires before the requested leaf validity")
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("nodeca: generate certificate serial: %w", err)
	}
	identity, _ := url.Parse("spiffe://nova/node/" + nodeID)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{}, // no account, email, hostname or tenant PII
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{identity},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.CACertificate, csr.PublicKey, i.Signer)
	if err != nil {
		return nil, fmt.Errorf("nodeca: sign node certificate: %w", err)
	}
	return der, nil
}

// NodeIDFromCertificate extracts the one permitted SPIFFE URI SAN identity.
// Chain and time validation must still be performed by crypto/tls or Verify.
func NodeIDFromCertificate(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.URIs) != 1 || len(cert.Subject.Names) != 0 || len(cert.EmailAddresses) != 0 || len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 {
		return "", errors.New("nodeca: certificate identity profile violation")
	}
	u := cert.URIs[0]
	if u.Scheme != "spiffe" || u.Host != "nova" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || !strings.HasPrefix(u.Path, "/node/") {
		return "", errors.New("nodeca: certificate identity URI is invalid")
	}
	id := strings.TrimPrefix(u.Path, "/node/")
	if !uuidPattern.MatchString(id) {
		return "", ErrInvalidNodeID
	}
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.UnknownExtKeyUsage) != 0 {
		return "", errors.New("nodeca: certificate usage profile violation")
	}
	return id, nil
}

func samePublicKey(a, b any) bool {
	aDER, errA := x509.MarshalPKIXPublicKey(a)
	bDER, errB := x509.MarshalPKIXPublicKey(b)
	return errA == nil && errB == nil && string(aDER) == string(bDER)
}
