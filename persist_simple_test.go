package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func psTestIdentity(t *testing.T) *psIdentity {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)},
		&ck.PublicKey, ck)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(ck)
	if err != nil {
		t.Fatal(err)
	}
	p := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	return &psIdentity{Version: 1, UUID: psDeriveUUID(p), RealityPriv: p,
		RealityPub: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		ShortID:    "abcd", SPX: "/",
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))}
}

func TestPSResolveOwnedTombstone(t *testing.T) {
	values, _ := psResolve(
		map[string]string{"TUNNEL_ENABLE": "1"},
		map[string]string{"TUNNEL_ENABLE": "1", "ARGO_DOMAIN": "panel.example", "TUNNEL_MODE": "fixed"},
		map[string]string{"TUNNEL_ENABLE": "", "PUBLIC_HOST": ""},
		map[string]bool{"relay": true})
	if values["TUNNEL_ENABLE"] != "" || values["PUBLIC_HOST"] != "" {
		t.Fatalf("tombstone must beat panel: %v", values)
	}
	if _, ok := values["TUNNEL_MODE"]; ok {
		t.Fatal("TUNNEL_MODE must never decide")
	}
}

func TestPSSettingsManualOffAndSecretDiscipline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "driftline-settings.dat")
	s := &psSettings{path: path}
	s.load()
	refused, err := s.save(map[string]string{
		"NODE_TCP": "off", "TUNNEL_ENABLE": "0",
		"ADMIN_PASSWORD": "hunter2-value", "STATE_SEAL_KEY": "k-value"})
	if err != nil {
		t.Fatal(err)
	}
	if len(refused) != 2 {
		t.Fatalf("refused=%v", refused)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "hunter2-value") {
		t.Fatal("secret value reached disk")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v", fi.Mode().Perm())
	}
	s2 := &psSettings{path: path}
	s2.load()
	if _, err := s2.save(map[string]string{"SITE_TITLE": "hi"}); err != nil {
		t.Fatal(err)
	}
	s3 := &psSettings{path: path}
	layer := s3.load()
	if layer["NODE_TCP"] != "off" || layer["TUNNEL_ENABLE"] != "0" {
		t.Fatalf("manual off lost: %v", layer)
	}
}

func TestPSIdentityBakAndDoubleBad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.dat")
	first := psTestIdentity(t)
	idn, how, err := psLoadIdentity(path, func() (*psIdentity, error) { return first, nil })
	if err != nil || how != "fresh" {
		t.Fatalf("how=%s err=%v", how, err)
	}
	other := psTestIdentity(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	idn2, how, err := psLoadIdentity(path, func() (*psIdentity, error) { return other, nil })
	if err != nil || how != "bak" || idn2.UUID != idn.UUID {
		t.Fatalf("bak restore changed identity: how=%s err=%v", how, err)
	}
	for _, p := range []string{path, path + ".bak"} {
		if err := os.WriteFile(p, []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	idn3, how, err := psLoadIdentity(path, func() (*psIdentity, error) { return other, nil })
	if err != nil || how != "replaced" || idn3.UUID == idn.UUID {
		t.Fatalf("double-bad: how=%s err=%v", how, err)
	}
	bads, _ := filepath.Glob(path + ".bad-*")
	if len(bads) != 2 {
		t.Fatalf("damaged copies kept=%v", bads)
	}
}
