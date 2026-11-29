package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
		"net/url"
	"regexp"
	"strings"
)

const ALPN = "nova-device-mtls/1"

var identifierPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

type DeviceRecord struct {
	TenantID string
	DeviceID string
	Active   bool
}

type DeviceRegistry interface {
	LookupDevice(deviceID string) (DeviceRecord, bool)
}

type DeviceRegistryMap map[string]DeviceRecord

func (r DeviceRegistryMap) LookupDevice(deviceID string) (DeviceRecord, bool) {
	record, ok := r[deviceID]
	return record, ok
}

// ParseDeviceURI extracts the pseudonymous tenant/device identity from the
// only accepted URI SAN form: spiffe://device.nova/tenant/{tenant}/device/{device}.
func ParseDeviceURI(uri *url.URL) (tenantID, deviceID string, err error) {
	if uri == nil || uri.Scheme != "spiffe" || uri.Host != "device.nova" ||
		uri.User != nil || uri.RawQuery != "" || uri.ForceQuery || uri.Fragment != "" || uri.RawPath != "" {
		return "", "", errors.New("invalid device URI SAN authority")
	}
	if !strings.HasPrefix(uri.Path, "/") || strings.HasSuffix(uri.Path, "/") { return "", "", errors.New("non-canonical device URI SAN path") }
	parts := strings.Split(strings.TrimPrefix(uri.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "tenant" || parts[2] != "device" ||
		!identifierPattern.MatchString(parts[1]) || !identifierPattern.MatchString(parts[3]) {
		return "", "", errors.New("invalid device URI SAN path")
	}
	return parts[1], parts[3], nil
}

// NewServerTLSConfig requires a trusted client certificate in the QUIC
// handshake, then binds its pseudonymous URI SAN to server-side device state.
// The registry must be concurrency-safe and must not perform network I/O here.
func NewServerTLSConfig(clientCAs *x509.CertPool, registry DeviceRegistry) (*tls.Config, error) {
	if clientCAs == nil || registry == nil {
		return nil, errors.New("client CA pool and device registry are required")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAs,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
				return errors.New("verified device certificate is required")
			}
			leaf := state.PeerCertificates[0]
			if len(leaf.URIs) != 1 {
				return errors.New("exactly one device URI SAN is required")
			}
			tenantID, deviceID, err := ParseDeviceURI(leaf.URIs[0])
			if err != nil {
				return err
			}
			record, ok := registry.LookupDevice(deviceID)
			if !ok {
				return errors.New("unknown device")
			}
			if !record.Active {
				return errors.New("device is revoked or inactive")
			}
			if record.DeviceID != deviceID || record.TenantID != tenantID {
				return errors.New("device tenant binding mismatch")
			}
			return nil
		},
	}, nil
}
