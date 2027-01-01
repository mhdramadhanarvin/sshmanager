package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const testID = "0123456789abcdef0123456789abcdef"

func openShare(key []byte, id, blob string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, raw, []byte(id))
}

func TestShareCert(t *testing.T) {
	now := time.Now()
	sc, err := newShareCert(testID, now, 4*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(sc.certLine)
	if err != nil {
		t.Fatal(err)
	}
	cert := pub.(*ssh.Certificate)
	caKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sc.caLine))
	if err != nil {
		t.Fatal(err)
	}
	checker := func(at time.Time) *ssh.CertChecker {
		return &ssh.CertChecker{
			IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), caKey.Marshal()) },
			Clock:           func() time.Time { return at },
		}
	}
	principal := "sshmanager-" + testID
	if err := checker(now).CheckCert(principal, cert); err != nil {
		t.Errorf("valid cert rejected: %v", err)
	}
	if err := checker(now.Add(-4*time.Minute)).CheckCert(principal, cert); err != nil {
		t.Errorf("clock drift window rejected: %v", err)
	}
	if err := checker(now.Add(4*time.Hour+time.Second)).CheckCert(principal, cert); err == nil {
		t.Error("cert accepted after expiry")
	}
	if err := checker(now).CheckCert("sshmanager-other", cert); err == nil {
		t.Error("cert accepted with wrong principal")
	}
	if len(cert.Permissions.Extensions) != 1 {
		t.Errorf("extensions = %v, want only permit-pty", cert.Permissions.Extensions)
	}
	if _, ok := cert.Permissions.Extensions["permit-pty"]; !ok {
		t.Error("permit-pty missing")
	}
}

func TestSealRoundTrip(t *testing.T) {
	key, err := newShareKey()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := sealShare(key, testID, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(blob)
	if len(raw) != 12+len("secret")+16 {
		t.Errorf("blob length %d, want nonce||ct||tag", len(raw))
	}
	got, err := openShare(key, testID, blob)
	if err != nil || string(got) != "secret" {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	if _, err := openShare(key, "ffffffffffffffffffffffffffffffff", blob); err == nil {
		t.Error("wrong share ID accepted as AAD")
	}
	other, _ := newShareKey()
	if _, err := openShare(other, testID, blob); err == nil {
		t.Error("wrong key accepted")
	}
}

func TestShareValidation(t *testing.T) {
	for _, c := range []struct {
		link, cert time.Duration
		ok         bool
	}{
		{15 * time.Minute, 4 * time.Hour, true},
		{time.Minute, time.Hour, true},
		{time.Hour, 8 * time.Hour, true},
		{30 * time.Second, 4 * time.Hour, false},
		{2 * time.Hour, 8 * time.Hour, false},
		{time.Hour, time.Hour, false},
		{15 * time.Minute, 9 * time.Hour, false},
	} {
		if err := validateShareTimes(c.link, c.cert); (err == nil) != c.ok {
			t.Errorf("validateShareTimes(%v, %v) = %v, want ok=%v", c.link, c.cert, err, c.ok)
		}
	}
	for _, c := range []struct {
		host, user string
		port       int
		ok         bool
	}{
		{"vps.example.com", "deploy", 22, true},
		{"-oProxyCommand=x", "deploy", 22, false},
		{"vps", "-x", 22, false},
		{"vps", "root;id", 22, false},
		{"vps", "deploy", 0, false},
		{"vps", "deploy", 65536, false},
	} {
		p := &Profile{Host: c.host, Username: c.user, Port: c.port, PrivateKeyContent: "x"}
		if err := validateShareProfile(p); (err == nil) != c.ok {
			t.Errorf("validateShareProfile(%+v) = %v, want ok=%v", p, err, c.ok)
		}
	}
	if err := validateShareProfile(&Profile{Host: "vps", Username: "deploy", Port: 22}); err == nil {
		t.Error("password-only profile accepted")
	}
}

func TestShareConfigURL(t *testing.T) {
	for _, c := range []struct {
		url string
		ok  bool
	}{
		{"https://share.example.workers.dev", true},
		{"http://localhost:8787", true},
		{"http://127.0.0.1:8787", true},
		{"http://share.example.com", false},
		{"share.example.com", false},
	} {
		t.Setenv("SSHMANAGER_SHARE_URL", c.url)
		t.Setenv("SSHMANAGER_SHARE_TOKEN", "t")
		if _, _, err := loadShareConfig(); (err == nil) != c.ok {
			t.Errorf("loadShareConfig(%q) = %v, want ok=%v", c.url, err, c.ok)
		}
	}
}

func TestShareIDFromArg(t *testing.T) {
	for _, c := range []struct {
		arg, want string
	}{
		{testID, testID},
		{"https://x.workers.dev/s/" + testID, testID},
		{"https://x.workers.dev/s/" + testID + "#AAAA", testID},
		{"https://x.workers.dev/s/ZZZ", ""},
		{"", ""},
	} {
		got, err := shareIDFromArg(c.arg)
		if (err == nil) != (c.want != "") || got != c.want {
			t.Errorf("shareIDFromArg(%q) = %q, %v; want %q", c.arg, got, err, c.want)
		}
	}
}

func TestShareInstallScript(t *testing.T) {
	line := "cert-authority,principals=\"sshmanager-x\" ssh-ed25519 AAAA sshmanager-share-x\n"
	for _, c := range []struct {
		name, pre, want string
		hasFile         bool
	}{
		{"no .ssh", "", line, false},
		{"empty file", "", line, true},
		{"no trailing newline", "old", "old\n" + line, true},
		{"trailing newline", "old\n", "old\n" + line, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			if c.hasFile {
				os.Mkdir(filepath.Join(home, ".ssh"), 0700)
				if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(c.pre), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", shareInstallScript)
			cmd.Env = append(os.Environ(), "HOME="+home)
			cmd.Stdin = strings.NewReader(line)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("script failed: %v: %s", err, out)
			}
			path := filepath.Join(home, ".ssh", "authorized_keys")
			got, err := os.ReadFile(path)
			if err != nil || string(got) != c.want {
				t.Errorf("authorized_keys = %q, %v; want %q", got, err, c.want)
			}
			if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() != 0600 {
				t.Errorf("mode %v, want 0600", fi.Mode().Perm())
			}
		})
	}
}
