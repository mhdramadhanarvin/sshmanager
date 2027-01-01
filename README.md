# SSH Manager

## Story Behind the Tool

Previously, I used Termius. I liked its elegant user interface, simplicity, and powerful SSH capabilities. However, after frequent use, I needed to sync with the Termius app on my mobile device. Choosing a trial session over a subscription, I felt I still needed time to subscribe. When the trial period ended, I lost all my host vaults and data on Termius without a single trace left on my local machine. This frustrating experience wasted valuable time as I had to rediscover and reconfigure my SSH hosts. Inspired by this inconvenience, I developed SSH Manager—a self-hosted tool for securely managing SSH profiles and keeping data under my control.

## Overview of How the Code Works

SSH Manager is a command-line tool written in Go that securely stores SSH connection profiles. Key components include:

- **Encryption**: Profiles are encrypted with AES-GCM using PBKDF2 key derivation from a master password. Data is stored in a local file (`profiles.enc`).
- **Profile Management**: Each profile includes name, host, port, username, password (optional), and private key content (optional, Base64-encoded).
- **Google Drive Sync**: Optional syncing via Google OAuth2. Uploads/downloads encrypted profiles to/from Drive for cross-device access without dependency on subscriptions.
- **Commands**: CLI commands handle adding, listing, deleting, and connecting to profiles. Authentication uses SSH keys or passwords.
- **Security**: Uses secure random salts and nonces. Temporary files for keys are cleaned up.

The tool stores data in `~/.sshmanager/` and integrates with the Google Drive API for cloud backup.

## Prerequisites

- Go 1.19+ (to build)
- System dependencies: `openssh-client`, `sshpass` (for password-based auth)
- Google Cloud Console account (for Drive sync): Create an OAuth2 app and replace placeholders in `main.go` with your client ID/secret.

## Installation

1. Clone the repository:

   ```
   git clone <repository-url>
   cd ssh-manager
   ```

2. Build the binary:

   ```
   go build -o sshmanager .
   ```

3. (Optional) Install globally:
   ```
   sudo mv sshmanager /usr/local/bin/
   ```

## Usage

Run the tool with commands. On first run, it prompts for Google Drive sync.

### Commands

- **Add Profile**: `sshmanager add` (interactive prompts for details)
- **List Profiles**: `sshmanager list` (shows profiles in a table)
- **Delete Profile**: `sshmanager delete <name>`
- **Connect**: `sshmanager connect <name>` (launches SSH session)
- **Auth Google**: `sshmanager auth` (authorize Drive access)
- **Settings**: `sshmanager setting` (enable/disable auto-sync)
- **Sync Manually**: `sshmanager sync` (upload/download to/from Drive)
- **Share Access**: `sshmanager share <name> [-link 15m] [-cert 4h]` (prints a one-time link, see below)
- **Cancel a Share**: `sshmanager unshare <id or link>`

Examples:

- Add a profile: `sshmanager add`
- Connect to "myserver": `sshmanager connect myserver`
- Enable sync: `sshmanager setting` (answer 'y')

Profiles auto-sync if enabled. Master password required for load/save.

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

## Building from Source

Ensure Go modules are handled:

```
go mod tidy
go build -o sshmanager .
```

For production, consider obfuscation or additional hardening.

This tool provides self-reliant SSH management, avoiding subscription lock-ins. For issues, check logs or enhance security.
