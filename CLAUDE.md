# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

`sshmanager` is a Go CLI that stores SSH profiles in one encrypted file, with optional Google Drive sync. Everything is in `package main`.

## Commands

```
go build -o sshmanager .                          # build the package, not main.go alone
go vet ./...
go test ./...
go test -run TestDecideSync ./...                 # single test
go test -run 'TestShareInstallScript/no_.ssh' ./...   # single subtest
```

Worker tests need a running local Worker:

```
cd worker
echo 'OWNER_TOKEN=test-token' > .dev.vars         # gitignored
npx wrangler@4 dev --port 8799
node test.mjs http://127.0.0.1:8799 test-token    # in another terminal
```

Running the binary reads and writes the real `~/.sshmanager`. The app finds it through `$HOME`, so set `HOME` to a temporary directory for manual tests. `ssh` ignores `$HOME` and still uses the real `~/.ssh`.

Runtime needs `ssh`, plus `sshpass` for password profiles. Drive sync needs `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` from a Desktop app OAuth client.

## Architecture

### Vault

- `~/.sshmanager/profiles.enc` is JSON holding the salt, the PBKDF2 iteration count and AES-GCM data. A missing `iterations` field means a legacy vault. Legacy vaults still open and are upgraded on the next save. Older binaries cannot open an upgraded vault.
- `Encrypt` sets `Profiles` to nil, so do not read profiles from a `SecureStorage` after saving it.
- `loadProfiles` keeps the password in memory so `saveProfiles` does not ask again. An empty password there means a new vault, which prompts for one twice.
- Write vault, settings and token files with `writeFileAtomic`. Truncating in place has lost data before.

### Sync

- `decideSync` is a pure three-way comparison of local hash, remote hash and `last_synced_md5` from `settings.json`. `syncVault` carries out the result, and `resolveConflict` asks the user and backs up the losing copy to `profiles.enc.bak`.
- Commands that change the vault call `loadProfiles(dir, true)`, which syncs before reading. Read-only commands pass `false`, which syncs only when the local vault is missing or empty. `saveProfiles` syncs after writing.
- `autoSync` only warns on failure, so local work continues. `syncDrive`, used by `sync`, returns the error.
- Downloads are checked by MD5 and `validateVault` before they replace the local file.

### Running ssh

- All profile connections go through `runSSH`. It writes the key to a temporary file and removes it afterwards, including on signals. Passwords reach `sshpass` through the environment, never the command line.
- It must return errors rather than call `log.Fatal`, which would skip removing the key. `connectProfile` turns the error into an exit code.

### Input

Use `ask` for prompts. It shares one buffered stdin scanner (`input`), and a second reader would lose piped input. Tests replace it with `useInput`, and use `useTempAppDir` to redirect `appDir`. Drive tests run against `fakeDrive`.

### Sharing (`share.go`, `worker/`)

- `share` creates a throwaway key and an expiring SSH certificate signed by a CA made for that share. It adds the CA public key to `authorized_keys` on the server, logs in with the certificate to verify it, encrypts the bundle, and uploads only ciphertext. The stored private key and the CA private key must never be uploaded or saved.
- The decryption key exists only in the link's `#` fragment. Never send it to the Worker or log it.
- The Worker uses one Durable Object per share so that only one redeem can succeed. Opening the page must not redeem, because chat apps preview links.
- `share.go` and the page script in `worker/src/index.js` implement the same format and must change together: blob is base64 of a 12-byte nonce then AES-256-GCM output, the share ID is the additional data, and the link key is unpadded base64url. The host and username patterns are also duplicated, because the page prints a command that users paste into a shell.
- The CLI reads `SSHMANAGER_SHARE_URL` and `SSHMANAGER_SHARE_TOKEN`. The token must match the Worker's `OWNER_TOKEN` secret.
