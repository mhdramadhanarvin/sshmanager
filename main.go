package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/oauth2/google"
	"golang.org/x/term"

	"golang.org/x/oauth2"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

const (
	cipherKeyLen    = 32
	saltLen         = 16
	iterCount       = 600_000
	legacyIterCount = 10_000
	maxIterCount    = 10_000_000
)

const vaultRemoteName = "sshmanager_profiles.enc"

var errSyncCancelled = errors.New("sync conflict not resolved, nothing changed")

type Profile struct {
	Name              string `json:"name"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Username          string `json:"username"`
	Password          string `json:"password,omitempty"`
	PrivateKeyContent string `json:"private_key_content,omitempty"`
}

type SecureStorage struct {
	Salt       []byte    `json:"salt"`
	Data       []byte    `json:"data"`
	Iterations int       `json:"iterations,omitempty"`
	Profiles   []Profile `json:"-"`
	password   string
}

type AppSettings struct {
	AutoSync      bool   `json:"auto_sync"`
	LastSyncedMD5 string `json:"last_synced_md5,omitempty"`
}

var appDir = os.Getenv("HOME") + "/.sshmanager"

func (s *SecureStorage) Encrypt(password string) error {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("failed to generate salt: %v", err)
	}
	s.Salt = salt
	s.Iterations = iterCount

	key := pbkdf2.Key([]byte(password), salt, iterCount, cipherKeyLen, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("failed to create cipher: %v", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("failed to create GCM: %v", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("failed to generate nonce: %v", err)
	}

	data, err := json.Marshal(s.Profiles)
	if err != nil {
		return fmt.Errorf("failed to marshal data: %v", err)
	}

	s.Data = gcm.Seal(nonce, nonce, data, nil)
	s.Profiles = nil
	return nil
}

func (s *SecureStorage) Decrypt(password string) error {
	if len(s.Salt) != saltLen {
		return fmt.Errorf("invalid salt length")
	}

	iter := s.Iterations
	if iter == 0 {
		iter = legacyIterCount
	}
	if iter < legacyIterCount || iter > maxIterCount {
		return fmt.Errorf("unsupported iteration count %d", iter)
	}

	key := pbkdf2.Key([]byte(password), s.Salt, iter, cipherKeyLen, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("failed to create cipher: %v", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("failed to create GCM: %v", err)
	}

	if len(s.Data) < gcm.NonceSize() {
		return fmt.Errorf("invalid data length")
	}

	nonce, ciphertext := s.Data[:gcm.NonceSize()], s.Data[gcm.NonceSize():]
	data, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return fmt.Errorf("decryption failed: %v", err)
	}

	return json.Unmarshal(data, &s.Profiles)
}

func promptPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	return string(bytePassword), err
}

var input = bufio.NewScanner(os.Stdin)

func ask(prompt string) (string, error) {
	fmt.Print(prompt)
	if !input.Scan() {
		if err := input.Err(); err != nil {
			return "", err
		}
		return "", io.EOF
	}
	return strings.TrimSpace(input.Text()), nil
}

func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}

func loadProfiles(dir string, fresh bool) (*SecureStorage, error) {
	path := filepath.Join(dir, "profiles.enc")
	if info, err := os.Stat(path); fresh || os.IsNotExist(err) || (err == nil && info.Size() == 0) {
		autoSync()
	}

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &SecureStorage{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		fmt.Println("Warning: local vault is empty, starting with no profiles.")
		return &SecureStorage{}, nil
	}

	var s SecureStorage
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}

	password, err := promptPassword("Enter master password : ")
	if err != nil {
		return nil, err
	}
	if err := s.Decrypt(password); err != nil {
		return nil, errors.New("wrong master password or corrupted vault")
	}
	s.password = password

	return &s, nil
}

func saveProfiles(dir string, s *SecureStorage) error {
	password := s.password
	for password == "" {
		p1, err := promptPassword("New master password : ")
		if err != nil {
			return err
		}
		p2, err := promptPassword("Confirm master password : ")
		if err != nil {
			return err
		}
		if p1 != "" && p1 == p2 {
			password = p1
		} else {
			fmt.Println("Passwords must match and must not be empty. Try again.")
		}
	}

	if err := s.Encrypt(password); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "profiles.enc"), data); err != nil {
		return err
	}

	autoSync()
	return nil
}

func autoSync() {
	settings, err := loadSettings()
	if err != nil {
		log.Printf("Warning: could not read settings, skipping Drive sync: %v", err)
		return
	}
	if !settings.AutoSync {
		return
	}
	if err := syncDrive(); err != nil {
		log.Printf("Warning: Drive sync failed, continuing with local data: %v", err)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("🚀 Usage: sshmanager <command>")
		fmt.Println()
		fmt.Println("Commands:")
		fmt.Println("  add       Add a new SSH entry.")
		fmt.Println("  edit      Edit a saved SSH entry.")
		fmt.Println("  list      List all entries")
		fmt.Println("  delete    Remove an entry")
		fmt.Println("  connect   Connect into saved SSH ")
		fmt.Println("  sync      Sync data to Google Drive")
		fmt.Println("  setting   Settings to sync Google Drive")
		fmt.Println("  auth      Auth into Google Account")
		fmt.Println("  share     Share temporary SSH access by link")
		fmt.Println("  unshare   Revoke an unused share link")
		os.Exit(1)
	}

	dir := os.Getenv("HOME") + "/.sshmanager"
	command := os.Args[1]

	switch command {
	case "add":
		addProfile(dir)
	case "list":
		listProfiles(dir, false)
	case "ls":
		listProfiles(dir, false)
	case "delete":
		if len(os.Args) < 3 {
			fmt.Println("Usage: sshmanager delete <name>")
			os.Exit(1)
		}
		deleteProfile(dir, os.Args[2])
	case "connect":
		if len(os.Args) < 3 {
			fmt.Println("Usage: sshmanager connect <name>")
			os.Exit(1)
		}
		connectProfile(dir, os.Args[2])
	case "setting":
		saveSetting()
	case "auth":
		authGoogle()
	case "sync":
		if err := syncDrive(); err != nil {
			log.Fatal(err)
		}
	case "edit":
		if len(os.Args) < 3 {
			fmt.Println("Usage: sshmanager edit <name>")
			os.Exit(1)
		}
		editProfile(dir, os.Args[2])
	case "share":
		if len(os.Args) < 3 {
			fmt.Println("Usage: sshmanager share <name> [-link 15m] [-cert 4h]")
			os.Exit(1)
		}
		if err := shareProfile(dir, os.Args[2], os.Args[3:]); err != nil {
			log.Fatal(err)
		}
	case "unshare":
		if len(os.Args) < 3 {
			fmt.Println("Usage: sshmanager unshare <id or link>")
			os.Exit(1)
		}
		if err := unshareProfile(os.Args[2]); err != nil {
			log.Fatal(err)
		}
	default:
		fmt.Println("Unknown command")
		os.Exit(1)
	}
}

func hasProfile(s *SecureStorage, name string, except int) bool {
	for i, p := range s.Profiles {
		if i != except && p.Name == name {
			return true
		}
	}
	return false
}

func validateProfile(p Profile) error {
	if p.Name == "" {
		return errors.New("name is required")
	}
	if p.Host == "" || strings.HasPrefix(p.Host, "-") {
		return fmt.Errorf("invalid host %q", p.Host)
	}
	if p.Username == "" {
		return errors.New("username is required")
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("port %d out of range 1-65535", p.Port)
	}
	return nil
}

func readKeyFile(path string) (string, error) {
	keyBytes, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	stat, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if stat.Mode().Perm()&0o077 != 0 {
		fmt.Printf("Warning: Key file '%s' is readable by others (permissions: %s). Consider securing it with 'chmod 600 %s'.\n", path, stat.Mode(), path)
	}
	return base64.StdEncoding.EncodeToString(keyBytes), nil
}

func addProfile(dir string) {
	s, err := loadProfiles(dir, true)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Adding a new SSH profile:")

	name, err := ask("Name: ")
	if err != nil {
		log.Fatal(err)
	}
	if hasProfile(s, name, -1) {
		log.Fatalf("Profile %q already exists.", name)
	}

	host, err := ask("Host: ")
	if err != nil {
		log.Fatal(err)
	}

	portStr, err := ask("Port (default 22): ")
	if err != nil {
		log.Fatal(err)
	}
	port := 22
	if portStr != "" {
		port, err = strconv.Atoi(portStr)
		if err != nil {
			log.Fatalf("Invalid port %q", portStr)
		}
	}

	username, err := ask("Username: ")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Print("Password (leave blank if using key): ")
	passwordBytes, err := term.ReadPassword(int(syscall.Stdin))
	if err != nil {
		log.Fatal(err)
	}
	password := string(passwordBytes)
	fmt.Println()

	keyPath, err := ask("Private key file path (leave blank if using password): ")
	if err != nil {
		log.Fatal(err)
	}

	var keyContent string
	if keyPath != "" {
		keyContent, err = readKeyFile(keyPath)
		if err != nil {
			log.Fatalf("Failed to read key file: %v", err)
		}
	}

	p := Profile{name, host, port, username, password, keyContent}
	if err := validateProfile(p); err != nil {
		log.Fatal(err)
	}
	s.Profiles = append(s.Profiles, p)

	if err := saveProfiles(dir, s); err != nil {
		log.Fatal(err)
	}

	fmt.Println("Profile added successfully.")
}

func listProfiles(dir string, quiet bool) {
	s, err := loadProfiles(dir, false)
	if err != nil {
		log.Fatal(err)
	}

	if len(s.Profiles) == 0 {
		fmt.Println("No profiles found.")
		return
	}

	if !quiet {
		fmt.Println("Stored profiles:")
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "\t\t\t")
	fmt.Println("📋 Profiles :")
	fmt.Fprintln(w, "Profile\tHost\tUsername\tAuth Type")
	for _, entry := range s.Profiles {
		authType := "Password"
		if entry.PrivateKeyContent != "" {
			authType = "Private Key"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", entry.Name, entry.Host, entry.Username, authType)
	}
	if err := w.Flush(); err != nil {
		log.Fatal(err)
	}
}

func deleteProfile(dir string, name string) {
	s, err := loadProfiles(dir, true)
	if err != nil {
		log.Fatal(err)
	}

	for i, p := range s.Profiles {
		if p.Name == name {
			s.Profiles = append(s.Profiles[:i], s.Profiles[i+1:]...)
			if err := saveProfiles(dir, s); err != nil {
				log.Fatal(err)
			}
			fmt.Println("Profile deleted.")
			return
		}
	}
	fmt.Println("Profile not found.")
	os.Exit(1)
}

func editProfile(dir string, name string) {
	s, err := loadProfiles(dir, true)
	if err != nil {
		log.Fatal(err)
	}

	var profileIndex int = -1
	for i, p := range s.Profiles {
		if p.Name == name {
			profileIndex = i
			break
		}
	}
	if profileIndex == -1 {
		fmt.Println("Profile not found.")
		os.Exit(1)
	}

	fmt.Println("Editing SSH profile. Leave fields blank to keep current values.")

	newName, err := ask(fmt.Sprintf("New name (current: %s): ", s.Profiles[profileIndex].Name))
	if err != nil {
		log.Fatal(err)
	}
	if newName != "" {
		if hasProfile(s, newName, profileIndex) {
			log.Fatalf("Profile %q already exists.", newName)
		}
		s.Profiles[profileIndex].Name = newName
	}

	host, err := ask(fmt.Sprintf("Host (current: %s): ", s.Profiles[profileIndex].Host))
	if err != nil {
		log.Fatal(err)
	}
	if host != "" {
		s.Profiles[profileIndex].Host = host
	}

	portStr, err := ask(fmt.Sprintf("Port (current: %d, default 22): ", s.Profiles[profileIndex].Port))
	if err != nil {
		log.Fatal(err)
	}
	if portStr != "" {
		newPort, err := strconv.Atoi(portStr)
		if err == nil && newPort >= 1 && newPort <= 65535 {
			s.Profiles[profileIndex].Port = newPort
		} else {
			fmt.Println("Invalid port, keeping current.")
		}
	}

	username, err := ask(fmt.Sprintf("Username (current: %s): ", s.Profiles[profileIndex].Username))
	if err != nil {
		log.Fatal(err)
	}
	if username != "" {
		s.Profiles[profileIndex].Username = username
	}

	fmt.Print("Password (leave blank to keep current): ")
	passwordBytes, err := term.ReadPassword(int(syscall.Stdin))
	if err != nil {
		log.Fatal(err)
	}
	password := string(passwordBytes)
	fmt.Println()
	if password != "" {
		s.Profiles[profileIndex].Password = password
	}

	keyPath, err := ask("Private key file path (leave blank to keep current): ")
	if err != nil {
		log.Fatal(err)
	}

	if keyPath != "" {
		keyContent, err := readKeyFile(keyPath)
		if err != nil {
			log.Fatalf("Failed to read key file: %v", err)
		}
		s.Profiles[profileIndex].PrivateKeyContent = keyContent
	}

	if err := validateProfile(s.Profiles[profileIndex]); err != nil {
		log.Fatal(err)
	}
	if err := saveProfiles(dir, s); err != nil {
		log.Fatal(err)
	}

	fmt.Println("Profile edited successfully.")
}

func connectProfile(dir string, name string) {
	s, err := loadProfiles(dir, false)
	if err != nil {
		log.Fatal(err)
	}

	var profile *Profile
	for _, p := range s.Profiles {
		if p.Name == name {
			profile = &p
			break
		}
	}
	if profile == nil {
		fmt.Println("Profile not found.")
		os.Exit(1)
	}

	if err := runSSH(*profile); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code := exitErr.ExitCode()
			if code < 0 {
				code = 1
			}
			os.Exit(code)
		}
		log.Fatal(err)
	}
}

func runSSH(p Profile) error {
	return runSSHWith(p, os.Stdin, nil)
}

// runSSHWith adds ssh options before the target and an optional remote command after it.
func runSSHWith(p Profile, stdin io.Reader, opts []string, remote ...string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	common := []string{"-p", strconv.Itoa(p.Port), "-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=10", "-o", "TCPKeepAlive=yes"}
	common = append(common, opts...)
	target := append([]string{"-l", p.Username, "--", p.Host}, remote...)

	var cmd *exec.Cmd
	switch {
	case p.PrivateKeyContent != "":
		keyBytes, err := base64.StdEncoding.DecodeString(p.PrivateKeyContent)
		if err != nil {
			return fmt.Errorf("failed to decode key content: %w", err)
		}
		keyFile, err := os.CreateTemp("", "sshmanager_key_*.pem")
		if err != nil {
			return fmt.Errorf("failed to create temp key file: %w", err)
		}
		defer os.Remove(keyFile.Name())
		if _, err := keyFile.Write(keyBytes); err != nil {
			keyFile.Close()
			return fmt.Errorf("failed to write key to temp file: %w", err)
		}
		if err := keyFile.Close(); err != nil {
			return fmt.Errorf("failed to close temp key file: %w", err)
		}
		cmd = exec.CommandContext(ctx, "ssh", append(append([]string{"-i", keyFile.Name()}, common...), target...)...)
	case p.Password != "":
		cmd = exec.CommandContext(ctx, "sshpass", append(append([]string{"-e", "ssh", "-o", "PubkeyAuthentication=no"}, common...), target...)...)
		cmd.Env = append(os.Environ(), "SSHPASS="+p.Password)
	default:
		return errors.New("No password or key specified.")
	}

	cmd.Stdin = stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	return cmd.Run()
}

func readSettings() (*AppSettings, error) {
	file, err := os.Open(filepath.Join(appDir, "settings.json"))
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var settings AppSettings
	if err := json.NewDecoder(file).Decode(&settings); err != nil {
		return nil, err
	}
	return &settings, nil
}

func loadSettings() (*AppSettings, error) {
	settings, err := readSettings()
	if err == nil || !os.IsNotExist(err) {
		return settings, err
	}

	// First run only: ask once about auto-sync.
	resp, err := ask("Enable auto-sync to Google Drive? (y/n): ")
	if err == io.EOF {
		return &AppSettings{}, nil
	}
	if err != nil {
		return nil, err
	}
	settings = &AppSettings{AutoSync: strings.EqualFold(resp, "y") || strings.EqualFold(resp, "yes")}
	return settings, saveSettings(settings)
}

func saveSettings(settings *AppSettings) error {
	data, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(appDir, "settings.json"), data)
}

func driveConfig() (*oauth2.Config, error) {
	clientID := os.Getenv("GOOGLE_CLIENT_ID")
	clientSecret := os.Getenv("GOOGLE_CLIENT_SECRET")
	if clientID == "" || clientSecret == "" {
		return nil, errors.New("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET environment variables are required")
	}
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       []string{drive.DriveFileScope},
		Endpoint:     google.Endpoint,
	}, nil
}

// loginGoogle runs the browser login on a loopback port and returns the token. It does not save anything.
func loginGoogle(config *oauth2.Config) (*oauth2.Token, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	config.RedirectURL = "http://" + ln.Addr().String() + "/"

	state := rand.Text()
	verifier := oauth2.GenerateVerifier()

	type result struct {
		code string
		err  error
	}
	results := make(chan result, 1)
	send := func(r result) {
		select {
		case results <- r:
		default:
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != state {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		if q.Get("error") != "" {
			send(result{err: errors.New("google did not grant access")})
			fmt.Fprintln(w, "Login failed. Return to the terminal.")
			return
		}
		if q.Get("code") == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}
		send(result{code: q.Get("code")})
		fmt.Fprintln(w, "Login complete. You can close this tab.")
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	fmt.Printf("Open this link in your browser:\n%s\n", config.AuthCodeURL(state,
		oauth2.AccessTypeOffline, oauth2.ApprovalForce, oauth2.S256ChallengeOption(verifier)))

	select {
	case r := <-results:
		if r.err != nil {
			return nil, r.err
		}
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: 30 * time.Second})
		return config.Exchange(ctx, r.code, oauth2.VerifierOption(verifier))
	case <-time.After(5 * time.Minute):
		return nil, errors.New("login timed out after 5 minutes")
	}
}

func getDriveClient() (*drive.Service, error) {
	config, err := driveConfig()
	if err != nil {
		return nil, err
	}
	tok, err := tokenFromFile(filepath.Join(appDir, "token.json"))
	if err != nil {
		return nil, errors.New("not logged in to Google, run 'sshmanager auth'")
	}
	if tok.AccessToken == "" && tok.RefreshToken == "" {
		return nil, errors.New("saved Google token is invalid, run 'sshmanager auth'")
	}

	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: 30 * time.Second})
	client := config.Client(ctx, tok)
	client.Timeout = 30 * time.Second
	return drive.NewService(ctx, option.WithHTTPClient(client))
}

func tokenFromFile(file string) (*oauth2.Token, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tok := &oauth2.Token{}
	err = json.NewDecoder(f).Decode(tok)
	return tok, err
}

func saveToken(path string, token *oauth2.Token) error {
	data, err := json.Marshal(token)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// vaultHash is the MD5 Drive reports for a file. It detects changes and truncation; it is not a security check.
func vaultHash(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// findRemote returns the vault's Drive file ID and MD5. The MD5 is "" when the file is empty or missing.
func findRemote(srv *drive.Service) (string, string, error) {
	resp, err := srv.Files.List().Q(fmt.Sprintf("name='%s' and trashed=false", vaultRemoteName)).
		OrderBy("modifiedTime desc").Fields("files(id,md5Checksum,size)").Do()
	if err != nil {
		return "", "", fmt.Errorf("list Drive files: %w", err)
	}
	if len(resp.Files) == 0 {
		return "", "", nil
	}
	f := resp.Files[0]
	if f.Size == 0 {
		return f.Id, "", nil
	}
	return f.Id, f.Md5Checksum, nil
}

// downloadVault fetches the vault and rejects bytes whose MD5 differs from Drive's, which catches truncated downloads.
func downloadVault(srv *drive.Service, fileID, wantMD5 string) ([]byte, error) {
	resp, err := srv.Files.Get(fileID).Download()
	if err != nil {
		return nil, fmt.Errorf("download from Drive: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("download from Drive: %w", err)
	}
	if vaultHash(data) != wantMD5 {
		return nil, errors.New("download from Drive failed MD5 check, nothing changed")
	}
	return data, nil
}

func uploadVault(srv *drive.Service, fileID string, data []byte) error {
	f := &drive.File{Name: vaultRemoteName}
	var err error
	if fileID != "" {
		_, err = srv.Files.Update(fileID, f).Media(bytes.NewReader(data)).Do()
	} else {
		_, err = srv.Files.Create(f).Media(bytes.NewReader(data)).Do()
	}
	if err != nil {
		return fmt.Errorf("upload to Drive: %w", err)
	}
	return nil
}

func validateVault(data []byte) error {
	var s SecureStorage
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("downloaded vault is not valid: %w", err)
	}
	if len(s.Salt) == 0 || len(s.Data) == 0 {
		return errors.New("downloaded vault is incomplete, nothing changed")
	}
	return nil
}

type syncAction int

const (
	syncNothing syncAction = iota
	syncUpload
	syncDownload
	syncInSync
	syncConflict
)

// decideSync compares local and remote vault hashes ("" means no content) with the hash from the last sync.
func decideSync(local, remote, last string) syncAction {
	switch {
	case local == "" && remote == "":
		return syncNothing
	case remote == "":
		return syncUpload
	case local == "":
		return syncDownload
	case local == remote:
		return syncInSync
	case remote == last:
		return syncUpload
	case local == last:
		return syncDownload
	default:
		return syncConflict
	}
}

// ponytail: two devices syncing at the same instant can still race; use Drive revision checks if that matters.
// syncVault applies one sync step. It returns the hash both sides now share, or "" when nothing is recorded.
func syncVault(srv *drive.Service, path string, local []byte, last string) (string, error) {
	localHash := vaultHash(local)
	fileID, remoteHash, err := findRemote(srv)
	if err != nil {
		return "", err
	}

	switch decideSync(localHash, remoteHash, last) {
	case syncNothing:
		fmt.Println("Nothing to sync.")
		return "", nil
	case syncInSync:
		fmt.Println("Already in sync.")
		return localHash, nil
	case syncUpload:
		if err := uploadVault(srv, fileID, local); err != nil {
			return "", err
		}
		fmt.Println("Uploaded to Drive.")
		return localHash, nil
	case syncDownload:
		data, err := downloadVault(srv, fileID, remoteHash)
		if err != nil {
			return "", err
		}
		if err := validateVault(data); err != nil {
			return "", err
		}
		if err := writeFileAtomic(path, data); err != nil {
			return "", err
		}
		fmt.Println("Downloaded from Drive.")
		return remoteHash, nil
	default:
		return resolveConflict(srv, path, local, fileID, remoteHash)
	}
}

// resolveConflict asks which copy wins. The losing copy goes to profiles.enc.bak before anything is overwritten.
func resolveConflict(srv *drive.Service, path string, local []byte, fileID, remoteHash string) (string, error) {
	backup := filepath.Join(filepath.Dir(path), "profiles.enc.bak")

	answer, err := ask("Local and Drive both changed. Keep [local] or [remote]? Anything else cancels: ")
	if err != nil {
		return "", errSyncCancelled
	}

	switch strings.ToLower(answer) {
	case "local":
		remote, err := downloadVault(srv, fileID, remoteHash)
		if err != nil {
			return "", err
		}
		if err := writeFileAtomic(backup, remote); err != nil {
			return "", fmt.Errorf("backup failed, nothing changed: %w", err)
		}
		if err := uploadVault(srv, fileID, local); err != nil {
			return "", err
		}
		fmt.Printf("Kept local. Drive copy saved to %s.\n", backup)
		return vaultHash(local), nil
	case "remote":
		remote, err := downloadVault(srv, fileID, remoteHash)
		if err != nil {
			return "", err
		}
		if err := validateVault(remote); err != nil {
			return "", err
		}
		if err := writeFileAtomic(backup, local); err != nil {
			return "", fmt.Errorf("backup failed, nothing changed: %w", err)
		}
		if err := writeFileAtomic(path, remote); err != nil {
			return "", err
		}
		fmt.Printf("Kept Drive copy. Local copy saved to %s.\n", backup)
		return remoteHash, nil
	}
	return "", errSyncCancelled
}

func saveSetting() {
	fmt.Println("Configuring auto-sync to Google Drive:")
	settings, err := readSettings()
	if err != nil {
		settings = &AppSettings{}
	}
	resp, err := ask("Enable auto-sync? (y/n): ")
	if err != nil {
		log.Fatal(err)
	}
	settings.AutoSync = strings.EqualFold(resp, "y") || strings.EqualFold(resp, "yes")
	if err := saveSettings(settings); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Setting saved.")
}

func authGoogle() {
	fmt.Println("Authenticating with Google...")
	config, err := driveConfig()
	if err != nil {
		log.Fatal("Authentication failed: ", err)
	}
	tok, err := loginGoogle(config)
	if err != nil {
		log.Fatal("Authentication failed: ", err)
	}
	if err := saveToken(filepath.Join(appDir, "token.json"), tok); err != nil {
		log.Fatal("Authentication failed: ", err)
	}
	fmt.Println("Authentication successful. Token saved.")
}

// syncDrive syncs the local vault with Drive. It aborts before any change when settings or the local vault cannot be read.
func syncDrive() error {
	settings, err := readSettings()
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cannot read settings, nothing changed: %w", err)
	}
	last := ""
	if settings != nil {
		last = settings.LastSyncedMD5
	}

	path := filepath.Join(appDir, "profiles.enc")
	local, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cannot read local vault, nothing changed: %w", err)
	}

	srv, err := getDriveClient()
	if err != nil {
		return err
	}
	synced, err := syncVault(srv, path, local, last)
	if err != nil {
		return err
	}

	// Without a settings file nothing is recorded, so a manual sync never creates one.
	if settings != nil && synced != "" && synced != last {
		settings.LastSyncedMD5 = synced
		return saveSettings(settings)
	}
	return nil
}
