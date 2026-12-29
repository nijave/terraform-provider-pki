// SPDX-License-Identifier: GPL-3.0-or-later

package pkcs12

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// testLeafCA makes a self-signed CA and a leaf key pair signed by it, enough
// to exercise Encode and EncodeWithFriendlyName.
func testLeafCA(t *testing.T) (leafKey *ecdsa.PrivateKey, leaf *x509.Certificate, ca *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey (CA): %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	// A nil parent would require template.Issuer == template.Subject; passing
	// the template as its own parent is the usual self-signed shortcut.
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate (CA): %v", err)
	}
	if ca, err = x509.ParseCertificate(caDER); err != nil {
		t.Fatalf("ParseCertificate (CA): %v", err)
	}

	leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey (leaf): %v", err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate (leaf): %v", err)
	}
	if leaf, err = x509.ParseCertificate(leafDER); err != nil {
		t.Fatalf("ParseCertificate (leaf): %v", err)
	}
	return leafKey, leaf, ca
}

// TestEncodeWithFriendlyNameNamesLeafAndKeyButNotChain checks that the
// friendlyName attribute lands on the end-entity certificate bag and the
// private key bag — the two bags Java reads the alias from — and that the CA
// chain bag stays unnamed.
func TestEncodeWithFriendlyNameNamesLeafAndKeyButNotChain(t *testing.T) {
	leafKey, leaf, ca := testLeafCA(t)

	out, err := Modern2023.EncodeWithFriendlyName(leafKey, leaf, []*x509.Certificate{ca}, "password", "nick-ipad")
	if err != nil {
		t.Fatalf("EncodeWithFriendlyName: %v", err)
	}

	blocks, err := ToPEM(out, "password")
	if err != nil {
		t.Fatalf("ToPEM: %v", err)
	}
	for _, block := range blocks {
		isLeaf := block.Type == certificateType && bytes.Equal(block.Bytes, leaf.Raw)
		isKey := block.Type == privateKeyType
		if !isLeaf && !isKey {
			if got, ok := block.Headers["friendlyName"]; ok {
				t.Errorf("%s block carries friendlyName %q; only the leaf cert and key bags get a name", block.Type, got)
			}
			continue
		}
		if got := block.Headers["friendlyName"]; got != "nick-ipad" {
			t.Errorf("%s block friendlyName = %q, want \"nick-ipad\"", block.Type, got)
		}
		if _, ok := block.Headers["localKeyId"]; !ok {
			t.Errorf("%s block lost its localKeyId header alongside friendlyName", block.Type)
		}
	}
}

// TestEncodeAndEmptyFriendlyNameYieldNoFriendlyNameHeader checks that plain
// Encode stays friendlyName-free and that an empty friendlyName is treated as
// no name at all.
func TestEncodeAndEmptyFriendlyNameYieldNoFriendlyNameHeader(t *testing.T) {
	leafKey, leaf, ca := testLeafCA(t)

	out, err := Modern2023.Encode(leafKey, leaf, []*x509.Certificate{ca}, "password")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	empty, err := Modern2023.EncodeWithFriendlyName(leafKey, leaf, []*x509.Certificate{ca}, "password", "")
	if err != nil {
		t.Fatalf("EncodeWithFriendlyName (empty): %v", err)
	}

	for name, data := range map[string][]byte{"Encode": out, "EncodeWithFriendlyName (empty)": empty} {
		blocks, err := ToPEM(data, "password")
		if err != nil {
			t.Fatalf("ToPEM (%s): %v", name, err)
		}
		for _, block := range blocks {
			if got, ok := block.Headers["friendlyName"]; ok {
				t.Errorf("%s: %s block carries friendlyName %q; want none", name, block.Type, got)
			}
		}
	}
}
