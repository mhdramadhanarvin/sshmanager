# SSH Manager

## Story Behind the Tool

Previously, I used Termius. I liked its elegant user interface, simplicity, and powerful SSH capabilities. However, after frequent use, I needed to sync with the Termius app on my mobile device. Choosing a trial session over a subscription, I felt I still needed time to subscribe. When the trial period ended, I lost all my host vaults and data on Termius without a single trace left on my local machine. This frustrating experience wasted valuable time as I had to rediscover and reconfigure my SSH hosts. Inspired by this inconvenience, I developed SSH Manager—a self-hosted tool for securely managing SSH profiles and keeping data under my control.

## How It Works

SSH Manager is a command-line tool written in Go that stores SSH connection profiles in one encrypted file.

- **Encryption**: Profiles are encrypted with AES-GCM. The key comes from your master password with PBKDF2 (600,000 iterations). The vault is `~/.sshmanager/profiles.enc`.
- **Profiles**: name, host, port, username, and either a password or a private key (stored Base64-encoded).
- **Google Drive sync**: optional. The vault is uploaded and downloaded as a single file. Sync detects conflicts instead of overwriting.
- **Temporary keys**: a private key is written to a temp file only while ssh runs, then removed.

## Prerequisites

- Go 1.25.3 or newer (to build)
- `openssh-client`, and `sshpass` for password-based profiles
- For Drive sync: a Google OAuth client of type **Desktop app** (see below)

## Installation

1. Clone the repository and enter it:

   ```
   git clone <repository-url>
   cd ssh-manager
   ```

2. Build the binary:

   ```
   go build -o sshmanager .
   ```

3. (Optional) Install it:

   ```
   sudo mv sshmanager /usr/local/bin/
   ```

## Google Drive Setup

1. In Google Cloud Console, create an OAuth client of type **Desktop app**.
2. Export its credentials:

   ```
   export GOOGLE_CLIENT_ID=your-client-id
   export GOOGLE_CLIENT_SECRET=your-client-secret
   ```

3. Run `sshmanager auth`. It prints a link. Open it in your browser and approve access.

If you run this on a remote machine, the browser is on another machine. The login listens on a random port on `127.0.0.1`, and that port is in the link (`redirect_uri`). Forward it from your computer, for example `ssh -L <port>:127.0.0.1:<port> user@remote`, then open the link.

If your OAuth app stays in "Testing" status, Google refresh tokens expire after 7 days. Run `sshmanager auth` again when sync asks you to.

## Usage

### Commands

- **Add Profile**: `sshmanager add` (asks for a new master password twice when the vault is new or empty)
- **Edit Profile**: `sshmanager edit <name>` (blank fields keep their current values)
- **List Profiles**: `sshmanager list` or `sshmanager ls`
- **Delete Profile**: `sshmanager delete <name>`
- **Connect**: `sshmanager connect <name>` (starts an ssh session)
- **Auth Google**: `sshmanager auth` (log in to Google Drive)
- **Settings**: `sshmanager setting` (turn auto-sync on or off)
- **Sync Manually**: `sshmanager sync` (works even when auto-sync is off)
- **Share Access**: `sshmanager share <name> [-link 15m] [-cert 4h]` (prints a one-time link, see below)
- **Cancel a Share**: `sshmanager unshare <id or link>`

Examples:

- Add a profile: `sshmanager add`
- Connect to "myserver": `sshmanager connect myserver`
- Enable sync: `sshmanager setting` (answer `y`)

### Master Password

Each command that reads the vault asks for the master password once. Saving reuses that password, so you are not asked again. A new vault asks for a new password twice. A wrong password never changes the vault.

### Sync and Conflicts

- With auto-sync on, `add`, `edit` and `delete` sync before they read the vault, and sync again after they save. `list` and `connect` sync only if the local vault is missing or empty.
- If the local vault and the Drive copy both changed since the last sync, sync asks you to keep `local`, keep `remote`, or cancel. Anything other than `local` or `remote` cancels and changes nothing.
- The copy you do not keep is saved to `~/.sshmanager/profiles.enc.bak`. Check it before you delete it.
- Two devices that sync at the exact same moment can still race. Sync one device at a time.

### Vault Upgrade (One Way)

The vault now uses 600,000 PBKDF2 iterations. Older vaults still open, and they are upgraded the next time they are saved. Binaries from before this change cannot open an upgraded vault, including the copy on Drive.

Before you use the new binary on real data:

```
cp -a ~/.sshmanager ~/.sshmanager.backup
```

### Upgrading From an Older Version

Older versions could leave private key files in `/tmp`. Check for leftovers and delete them:

```
ls /tmp/sshmanager_key_*.pem
```

The current version removes its key file after each connection.

## Sharing Temporary Access

`sshmanager share <name>` gives another person temporary SSH access through a one-time link. They only need a browser and an `ssh` client.

Your stored private key is never sent. The CLI creates a throwaway key with an expiring SSH certificate, encrypts both, and uploads only the ciphertext to a Cloudflare Worker that you host. The decryption key is in the `#` part of the link, which browsers do not send to the server.

| | Default | Maximum |
|---|---|---|
| Link (`-link`) | 15 minutes, one use | 1 hour |
| Certificate (`-cert`) | 4 hours | 8 hours |

Both start counting when you create the share. Only profiles that use a private key can be shared.

### Security limits

- Anyone who has an unused link can use it. Send it over a private channel.
- The recipient gets a full shell as the profile's user. They can read that user's data and could add their own permanent key. Share a limited account, not root.
- `unshare` cancels a link that has not been used. Access that was already retrieved works until the certificate expires.
- Expiry blocks new logins. It does not close a session that is already open.
- The link page is served by your Worker. Anyone who controls that Cloudflare account could change the page to capture link keys.

### Set up the Worker

Requires Node.js and a Cloudflare account.

```
cd worker
npx wrangler@4 login
npx wrangler@4 deploy
openssl rand -hex 32                     # your owner token, keep it secret
npx wrangler@4 secret put OWNER_TOKEN    # paste the token
```

Then set these where you run `sshmanager`, using the URL that `deploy` printed:

```
export SSHMANAGER_SHARE_URL=https://sshmanager-share.<your-subdomain>.workers.dev
export SSHMANAGER_SHARE_TOKEN=<owner token>
```

To use your own domain, it must be a zone in the same Cloudflare account. Uncomment `routes` in `worker/wrangler.jsonc`, set your hostname, deploy again, and update `SSHMANAGER_SHARE_URL`.

### Clean up the server

Each share adds one line ending in `sshmanager-share-<id>` to `~/.ssh/authorized_keys` on the server. The line cannot grant access after the certificate expires, because its signing key is never saved. To remove these lines once no share is active:

```
sed -i.bak '/ sshmanager-share-[0-9a-f]*$/d' ~/.ssh/authorized_keys
```
