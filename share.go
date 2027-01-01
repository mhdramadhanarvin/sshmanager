package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	shareHostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]*$`)
	shareUserRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]*$`)
	shareIDRe   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	shareClient = &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

// Runs on the VPS as the login user. The trust line arrives on stdin. No single quotes: it is sent inside sh -c '...'.
const shareInstallScript = `set -e; umask 077; mkdir -p "$HOME/.ssh"; f="$HOME/.ssh/authorized_keys"; touch "$f"; if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then printf "\n" >> "$f"; fi; cat >> "$f"`

type shareCert struct {
	keyPEM   []byte // throwaway user private key, OpenSSH format
	certLine []byte // certificate, authorized_keys format
	caLine   string // CA public key as an authorized_keys line for the VPS
	expires  time.Time
}

type sharePayload struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	PrivateKey  string `json:"private_key"`
	Certificate string `json:"certificate"`
	ExpiresAt   string `json:"expires_at"`
}

func loadShareConfig() (string, string, error) {
	base := strings.TrimSuffix(os.Getenv("SSHMANAGER_SHARE_URL"), "/")
	token := os.Getenv("SSHMANAGER_SHARE_TOKEN")
	if base == "" || token == "" {
		return "", "", errors.New("set SSHMANAGER_SHARE_URL and SSHMANAGER_SHARE_TOKEN")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", "", errors.New("SSHMANAGER_SHARE_URL must be an absolute URL")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", "", errors.New("SSHMANAGER_SHARE_URL must use https (http only for localhost)")
	}
	return base, token, nil
}

func validateShareTimes(link, cert time.Duration) error {
	if link < time.Minute || link > time.Hour {
		return errors.New("-link must be between 1m and 1h")
	}
	if cert <= link || cert > 8*time.Hour {
		return errors.New("-cert must be longer than -link and at most 8h")
	}
	return nil
}

func validateShareProfile(p *Profile) error {
	if p.PrivateKeyContent == "" {
		return errors.New("share needs a key profile; password profiles are not supported")
	}
	if !shareHostRe.MatchString(p.Host) {
		return fmt.Errorf("invalid host %q", p.Host)
	}
	if !shareUserRe.MatchString(p.Username) {
		return fmt.Errorf("invalid username %q", p.Username)
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("invalid port %d", p.Port)
	}
	return nil
}

func shareIDFromArg(arg string) (string, error) {
	if i := strings.Index(arg, "#"); i >= 0 {
		arg = arg[:i]
	}
	if i := strings.LastIndex(arg, "/s/"); i >= 0 {
		arg = arg[i+3:]
	}
	if !shareIDRe.MatchString(arg) {
		return "", errors.New("invalid share ID or link")
	}
	return arg, nil
}

func newShareID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newShareKey() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

func newShareCert(id string, now time.Time, ttl time.Duration) (*shareCert, error) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	userPub, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		return nil, err
	}
	userKey, err := ssh.NewPublicKey(userPub)
	if err != nil {
		return nil, err
	}
	expires := now.Add(ttl)
	cert := &ssh.Certificate{
		Key:             userKey,
		CertType:        ssh.UserCert,
		KeyId:           "sshmanager-share-" + id,
		ValidPrincipals: []string{"sshmanager-" + id},
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(expires.Unix()),
		Permissions:     ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(userPriv, "sshmanager-share-"+id)
	if err != nil {
		return nil, err
	}
	caFields := strings.Fields(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))
	return &shareCert{
		keyPEM:   pem.EncodeToMemory(block),
		certLine: ssh.MarshalAuthorizedKey(cert),
		caLine: fmt.Sprintf(`cert-authority,principals="sshmanager-%s" %s %s sshmanager-share-%s`+"\n",
			id, caFields[0], caFields[1], id),
		expires: expires,
	}, nil
}

// sealShare returns base64(nonce || ciphertext+tag) with the share ID as AAD.
func sealShare(key []byte, id string, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(nil, nil, plaintext, []byte(id))), nil
}

// verifyShareLogin proves the new certificate works before the link is published.
func verifyShareLogin(p *Profile, sc *shareCert) error {
	dir, err := os.MkdirTemp("", "sshmanager_verify_*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	keyPath := filepath.Join(dir, "share_key")
	certPath := keyPath + "-cert.pub"
	if err := os.WriteFile(keyPath, sc.keyPEM, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(certPath, sc.certLine, 0600); err != nil {
		return err
	}
	cmd := exec.Command("ssh", "-F", "none",
		"-i", keyPath,
		"-o", "CertificateFile="+certPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-p", strconv.Itoa(p.Port),
		fmt.Sprintf("%s@%s", p.Username, p.Host),
		"true")
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func shareAPI(method, base, token, id string, body []byte) (int, error) {
	req, err := http.NewRequest(method, base+"/api/shares/"+id, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := shareClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

func confirmShare(in io.Reader, out io.Writer, p *Profile, certTTL time.Duration) bool {
	fmt.Fprintf(out, "This gives the recipient a shell as %s@%s for up to %s:\n", p.Username, p.Host, certTTL)
	fmt.Fprintln(out, "- Anyone holding an unused link can use it. Send it over a private channel.")
	fmt.Fprintln(out, "- They get a full shell. They can read data or add their own permanent SSH key before expiry.")
	fmt.Fprintln(out, "- Expiry blocks new logins. It does not close a session already open.")
	fmt.Fprintln(out, "- The share page's JavaScript comes from your Worker. Whoever controls that Cloudflare account could capture link keys.")
	if p.Username == "root" {
		fmt.Fprintln(out, "WARNING: this is root. Share a limited account instead.")
	}
	fmt.Fprint(out, "Continue? [y/N]: ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func shareProfile(dir, name string, args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	linkTTL := fs.Duration("link", 15*time.Minute, "link lifetime, 1m to 1h")
	certTTL := fs.Duration("cert", 4*time.Hour, "certificate lifetime, longer than -link and at most 8h")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := validateShareTimes(*linkTTL, *certTTL); err != nil {
		return err
	}
	base, token, err := loadShareConfig()
	if err != nil {
		return err
	}

	s, err := loadProfiles(dir)
	if err != nil {
		return err
	}
	var p *Profile
	for i := range s.Profiles {
		if s.Profiles[i].Name == name {
			p = &s.Profiles[i]
			break
		}
	}
	if p == nil {
		return errors.New("profile not found")
	}
	if err := validateShareProfile(p); err != nil {
		return err
	}
	if !confirmShare(os.Stdin, os.Stdout, p, *certTTL) {
		return errors.New("aborted")
	}

	id, err := newShareID()
	if err != nil {
		return err
	}
	key, err := newShareKey()
	if err != nil {
		return err
	}
	now := time.Now()
	sc, err := newShareCert(id, now, *certTTL)
	if err != nil {
		return err
	}

	// Trust line on the VPS. If anything below fails it is inert: the CA private key is discarded.
	// IdentitiesOnly: a full ssh-agent can otherwise hit the server's MaxAuthTries before the profile's key is tried.
	if err := runKeySSH(p, strings.NewReader(sc.caLine), []string{"-o", "IdentitiesOnly=yes"}, "sh -c '"+shareInstallScript+"'"); err != nil {
		return fmt.Errorf("installing trust line failed (any line left on the server is inert): %w", err)
	}
	if err := verifyShareLogin(p, sc); err != nil {
		return fmt.Errorf("verification login failed, nothing published (trust line left on server is inert): %w", err)
	}

	payload, err := json.Marshal(sharePayload{
		Host:        p.Host,
		Port:        p.Port,
		Username:    p.Username,
		PrivateKey:  string(sc.keyPEM),
		Certificate: string(sc.certLine),
		ExpiresAt:   sc.expires.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	blob, err := sealShare(key, id, payload)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"blob": blob, "ttlSeconds": int(linkTTL.Seconds())})
	if err != nil {
		return err
	}
	status, err := shareAPI(http.MethodPut, base, token, id, body)
	if err != nil {
		return fmt.Errorf("upload failed (trust line left on server is inert): %w", err)
	}
	if status != http.StatusCreated {
		return fmt.Errorf("upload failed: HTTP %d (trust line left on server is inert)", status)
	}

	fmt.Printf("Link (opens once): %s/s/%s#%s\n", base, id, base64.RawURLEncoding.EncodeToString(key))
	fmt.Printf("Link expires:   %s\n", now.Add(*linkTTL).Format(time.RFC3339))
	fmt.Printf("Access expires: %s\n", sc.expires.Format(time.RFC3339))
	fmt.Printf("Revoke unused link: sshmanager unshare %s\n", id)
	return nil
}

func unshareProfile(arg string) error {
	id, err := shareIDFromArg(arg)
	if err != nil {
		return err
	}
	base, token, err := loadShareConfig()
	if err != nil {
		return err
	}
	status, err := shareAPI(http.MethodDelete, base, token, id, nil)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("revoke failed: HTTP %d", status)
	}
	fmt.Println("Link revoked. A certificate already retrieved stays valid until it expires.")
	return nil
}
