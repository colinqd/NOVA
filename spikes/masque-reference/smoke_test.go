package masquereference_test

import (
	"testing"

	_ "github.com/quic-go/connect-ip-go"
	_ "github.com/quic-go/masque-go"
)

func TestReferencePackagesCompile(t *testing.T) {
	// Importing the upstream packages is the build-smoke acceptance check.
	// This test does not claim CONNECT-UDP/CONNECT-IP interoperability.
}
