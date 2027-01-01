package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/pbkdf2"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

func useTempAppDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := appDir
	appDir = dir
	t.Cleanup(func() { appDir = old })
	return dir
}

func useInput(t *testing.T, s string) {
	t.Helper()
	old := input
	input = bufio.NewScanner(strings.NewReader(s))
	t.Cleanup(func() { input = old })
}

func TestVaultRoundTrip(t *testing.T) {
	s := SecureStorage{Profiles: []Profile{{Name: "a", Host: "h", Port: 22, Username: "u", Password: "p"}}}
	if err := s.Encrypt("secret"); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}

	var ok SecureStorage
	if err := json.Unmarshal(data, &ok); err != nil {
		t.Fatal(err)
	}
	if err := ok.Decrypt("secret"); err != nil {
		t.Fatal(err)
	}
	if len(ok.Profiles) != 1 || ok.Profiles[0].Name != "a" {
		t.Fatalf("round trip lost profiles: %+v", ok.Profiles)
	}

	var bad SecureStorage
	if err := json.Unmarshal(data, &bad); err != nil {
		t.Fatal(err)
	}
	if err := bad.Decrypt("wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestLegacyVaultMigrates(t *testing.T) {
	// Build a vault the way the old binary did: 10,000 iterations, no iterations field.
	salt := make([]byte, saltLen)
	rand.Read(salt)
	key := pbkdf2.Key([]byte("pw"), salt, legacyIterCount, cipherKeyLen, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	plain, _ := json.Marshal([]Profile{{Name: "old", Host: "h", Port: 22, Username: "u"}})
	legacy := SecureStorage{Salt: salt, Data: gcm.Seal(nonce, nonce, plain, nil)}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "iterations") {
		t.Fatal("legacy vault should not have an iterations field")
	}

	var s SecureStorage
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if err := s.Decrypt("pw"); err != nil {
		t.Fatalf("legacy vault did not open: %v", err)
	}
	if err := s.Encrypt("pw"); err != nil {
		t.Fatal(err)
	}
	if s.Iterations != iterCount {
		t.Fatalf("saved with %d iterations, want %d", s.Iterations, iterCount)
	}
}

func TestDecideSync(t *testing.T) {
	cases := []struct {
		name                string
		local, remote, last string
		want                syncAction
	}{
		{"both empty", "", "", "", syncNothing},
		{"remote empty", "a", "", "", syncUpload},
		{"local empty", "", "b", "", syncDownload},
		{"equal", "a", "a", "", syncInSync},
		{"remote unchanged", "a", "b", "b", syncUpload},
		{"local unchanged", "a", "b", "a", syncDownload},
		{"both changed", "a", "b", "c", syncConflict},
	}
	for _, c := range cases {
		if got := decideSync(c.local, c.remote, c.last); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestValidateProfile(t *testing.T) {
	good := Profile{Name: "n", Host: "h", Port: 22, Username: "u"}
	if err := validateProfile(good); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	bad := map[string]Profile{
		"empty name":  {Name: "", Host: "h", Port: 22, Username: "u"},
		"port 0":      {Name: "n", Host: "h", Port: 0, Username: "u"},
		"port 65536":  {Name: "n", Host: "h", Port: 65536, Username: "u"},
		"option host": {Name: "n", Host: "-oProxyCommand=x", Port: 22, Username: "u"},
	}
	for name, p := range bad {
		if err := validateProfile(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "new" {
		t.Fatalf("content %q, want new", got)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %d entries", len(entries))
	}
}

func TestSaveSettingKeepsLastSynced(t *testing.T) {
	useTempAppDir(t)
	if err := saveSettings(&AppSettings{LastSyncedMD5: "abc"}); err != nil {
		t.Fatal(err)
	}
	useInput(t, "yes\n")
	saveSetting()

	got, err := readSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !got.AutoSync || got.LastSyncedMD5 != "abc" {
		t.Fatalf("settings %+v, want AutoSync and LastSyncedMD5 abc", got)
	}
}

func TestManualSyncWithoutSettingsDoesNotPrompt(t *testing.T) {
	dir := useTempAppDir(t)
	t.Setenv("GOOGLE_CLIENT_ID", "id")
	t.Setenv("GOOGLE_CLIENT_SECRET", "secret")
	useInput(t, "y\n")

	if err := syncDrive(); err == nil {
		t.Fatal("expected error without a Google token")
	}
	if _, err := os.Stat(filepath.Join(dir, "settings.json")); !os.IsNotExist(err) {
		t.Fatal("manual sync created settings.json")
	}
	if _, err := os.Stat(filepath.Join(dir, "token.json")); !os.IsNotExist(err) {
		t.Fatal("unexpected token.json")
	}
}

const fakeSSH = `#!/bin/sh
echo "ssh $*" >> "$LOG"
prev=""
for a in "$@"; do
  if [ "$prev" = "-i" ]; then
    echo "keypath=$a" >> "$LOG"
    if [ -e "$a" ]; then echo "keymode=$(stat -c %a "$a")" >> "$LOG"; fi
  fi
  prev="$a"
done
exit 255
`

const fakeSshpass = `#!/bin/sh
echo "sshpass $*" >> "$LOG"
echo "sshpass-env SSHPASS=$SSHPASS" >> "$LOG"
[ "$1" = "-e" ] && shift
exec "$@"
`

func TestRunSSHCleansKeyAndHidesPassword(t *testing.T) {
	bin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "calls.log")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("LOG", logFile)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(fakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "sshpass"), []byte(fakeSshpass), 0o755); err != nil {
		t.Fatal(err)
	}

	// Key auth: ssh exits 255; the key file must be gone afterwards.
	keyProfile := Profile{Name: "k", Host: "127.0.0.1", Port: 1, Username: "u",
		PrivateKeyContent: base64.StdEncoding.EncodeToString([]byte("KEY"))}
	err := runSSH(keyProfile)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 255 {
		t.Fatalf("key run: got %v, want exit 255", err)
	}
	logged, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logged), "keymode=600") {
		t.Fatalf("key file not mode 600 during ssh:\n%s", logged)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("key file left in TMPDIR: %v", entries)
	}

	// Password auth: the password goes to the environment, never to argv.
	err = runSSH(Profile{Name: "p", Host: "127.0.0.1", Port: 1, Username: "u", Password: "hunter2"})
	if !errors.As(err, &ee) || ee.ExitCode() != 255 {
		t.Fatalf("password run: got %v, want exit 255", err)
	}
	logged, _ = os.ReadFile(logFile)
	for _, line := range strings.Split(string(logged), "\n") {
		if (strings.HasPrefix(line, "ssh ") || strings.HasPrefix(line, "sshpass ")) && strings.Contains(line, "hunter2") {
			t.Fatalf("password visible in ssh argv: %s", line)
		}
	}
	if !strings.Contains(string(logged), "sshpass-env SSHPASS=hunter2") {
		t.Fatalf("password not passed via SSHPASS:\n%s", logged)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("temp files left in TMPDIR: %v", entries)
	}
}

// fakeDrive is a minimal Drive v3 server for the vault file.
type fakeDrive struct {
	t          *testing.T
	mu         sync.Mutex
	exists     bool
	id         string
	content    []byte
	claimMD5   string   // when set, Drive reports this MD5 instead of the real one
	writes     []string // "create" or "update:<id>"
	bodies     [][]byte // media bytes received by create and update
	unexpected []string
}

func mediaBody(t *testing.T, r *http.Request) []byte {
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		t.Errorf("bad content type: %v", err)
		return nil
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	if _, err := mr.NextPart(); err != nil {
		t.Errorf("missing metadata part: %v", err)
		return nil
	}
	part, err := mr.NextPart()
	if err != nil {
		t.Errorf("missing media part: %v", err)
		return nil
	}
	data, _ := io.ReadAll(part)
	return data
}

func (f *fakeDrive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/files":
		if !f.exists {
			fmt.Fprint(w, `{"files":[]}`)
			return
		}
		md5 := f.claimMD5
		if md5 == "" {
			md5 = vaultHash(f.content)
		}
		fmt.Fprintf(w, `{"files":[{"id":%q,"md5Checksum":%q,"size":"%d"}]}`, f.id, md5, len(f.content))
	case r.Method == http.MethodGet && r.URL.Path == "/files/"+f.id:
		w.Write(f.content)
	case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
		data := mediaBody(f.t, r)
		f.writes = append(f.writes, "create")
		f.bodies = append(f.bodies, data)
		f.exists, f.id, f.content, f.claimMD5 = true, "new-id", data, ""
		fmt.Fprintf(w, `{"id":%q}`, f.id)
	case r.Method == http.MethodPatch && r.URL.Path == "/upload/drive/v3/files/"+f.id:
		data := mediaBody(f.t, r)
		f.writes = append(f.writes, "update:"+f.id)
		f.bodies = append(f.bodies, data)
		f.content, f.claimMD5 = data, ""
		fmt.Fprintf(w, `{"id":%q}`, f.id)
	default:
		f.unexpected = append(f.unexpected, r.Method+" "+r.URL.Path)
		http.NotFound(w, r)
	}
}

func (f *fakeDrive) state() (writes []string, bodies [][]byte, unexpected []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes, f.bodies, f.unexpected
}

func newFakeDrive(t *testing.T, f *fakeDrive) *drive.Service {
	t.Helper()
	f.t = t
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	svc, err := drive.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

const validVault = `{"salt":"c2FsdA==","data":"ZGF0YQ=="}`

func TestSyncUploadSendsLocalBytes(t *testing.T) {
	f := &fakeDrive{}
	svc := newFakeDrive(t, f)
	local := []byte("local-vault-bytes")
	got, err := syncVault(svc, filepath.Join(t.TempDir(), "profiles.enc"), local, "")
	if err != nil {
		t.Fatal(err)
	}
	writes, bodies, unexpected := f.state()
	if len(writes) != 1 || writes[0] != "create" || string(bodies[0]) != string(local) {
		t.Fatalf("writes %v bodies %q", writes, bodies)
	}
	if got != vaultHash(local) || len(unexpected) != 0 {
		t.Fatalf("recorded %q, unexpected %v", got, unexpected)
	}
}

func TestSyncRepairsZeroByteRemote(t *testing.T) {
	f := &fakeDrive{exists: true, id: "f1", content: nil}
	svc := newFakeDrive(t, f)
	if _, err := syncVault(svc, filepath.Join(t.TempDir(), "profiles.enc"), []byte("L"), ""); err != nil {
		t.Fatal(err)
	}
	writes, bodies, _ := f.state()
	if len(writes) != 1 || writes[0] != "update:f1" || string(bodies[0]) != "L" {
		t.Fatalf("writes %v bodies %q, want one update of f1 with L", writes, bodies)
	}
}

func TestTruncatedDownloadKeepsLocal(t *testing.T) {
	dir := useTempAppDir(t)
	path := filepath.Join(dir, "profiles.enc")
	os.WriteFile(path, []byte("L"), 0o600)
	f := &fakeDrive{exists: true, id: "f1", content: []byte("RR"), claimMD5: vaultHash([]byte("RRRR"))}
	svc := newFakeDrive(t, f)

	// Local matches the last sync, so Drive's newer copy is downloaded and fails the MD5 check.
	if _, err := syncVault(svc, path, []byte("L"), vaultHash([]byte("L"))); err == nil {
		t.Fatal("truncated download accepted")
	}
	got, _ := os.ReadFile(path)
	if string(got) != "L" {
		t.Fatalf("local vault changed to %q", got)
	}
}

func TestInvalidDownloadKeepsLocal(t *testing.T) {
	dir := useTempAppDir(t)
	path := filepath.Join(dir, "profiles.enc")
	os.WriteFile(path, []byte("L"), 0o600)
	f := &fakeDrive{exists: true, id: "f1", content: []byte("not a vault")}
	svc := newFakeDrive(t, f)

	if _, err := syncVault(svc, path, []byte("L"), vaultHash([]byte("L"))); err == nil {
		t.Fatal("invalid vault accepted")
	}
	got, _ := os.ReadFile(path)
	if string(got) != "L" {
		t.Fatalf("local vault changed to %q", got)
	}
}

func TestConflictCancelChangesNothing(t *testing.T) {
	dir := useTempAppDir(t)
	path := filepath.Join(dir, "profiles.enc")
	os.WriteFile(path, []byte("L"), 0o600)
	f := &fakeDrive{exists: true, id: "f1", content: []byte("R")}
	svc := newFakeDrive(t, f)
	useInput(t, "\n")

	_, err := syncVault(svc, path, []byte("L"), "old")
	if !errors.Is(err, errSyncCancelled) {
		t.Fatalf("got %v, want cancel error", err)
	}
	writes, _, _ := f.state()
	if len(writes) != 0 {
		t.Fatalf("Drive written on cancel: %v", writes)
	}
	if got, _ := os.ReadFile(path); string(got) != "L" {
		t.Fatalf("local changed to %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "profiles.enc.bak")); !os.IsNotExist(err) {
		t.Fatal("backup written on cancel")
	}
}

func TestConflictKeepLocal(t *testing.T) {
	dir := useTempAppDir(t)
	path := filepath.Join(dir, "profiles.enc")
	os.WriteFile(path, []byte("L"), 0o600)
	f := &fakeDrive{exists: true, id: "f1", content: []byte("R")}
	svc := newFakeDrive(t, f)
	useInput(t, "local\n")

	if _, err := syncVault(svc, path, []byte("L"), "old"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "profiles.enc.bak")); string(got) != "R" {
		t.Fatalf("backup %q, want the Drive copy R", got)
	}
	if got, _ := os.ReadFile(path); string(got) != "L" {
		t.Fatalf("local changed to %q", got)
	}
	writes, bodies, _ := f.state()
	if len(writes) != 1 || writes[0] != "update:f1" || string(bodies[0]) != "L" {
		t.Fatalf("writes %v bodies %q", writes, bodies)
	}
}

func TestConflictKeepRemote(t *testing.T) {
	dir := useTempAppDir(t)
	path := filepath.Join(dir, "profiles.enc")
	os.WriteFile(path, []byte("L"), 0o600)
	f := &fakeDrive{exists: true, id: "f1", content: []byte(validVault)}
	svc := newFakeDrive(t, f)
	useInput(t, "remote\n")

	if _, err := syncVault(svc, path, []byte("L"), "old"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "profiles.enc.bak")); string(got) != "L" {
		t.Fatalf("backup %q, want the local copy L", got)
	}
	if got, _ := os.ReadFile(path); string(got) != validVault {
		t.Fatalf("local is %q, want Drive copy", got)
	}
	if writes, _, _ := f.state(); len(writes) != 0 {
		t.Fatalf("Drive written when keeping remote: %v", writes)
	}
}
