# Usage

## Commands

- **Add Profile**: `sshmanager add` (asks for a new master password twice when the vault is new or empty)
- **Edit Profile**: `sshmanager edit <name>` (blank fields keep their current values)
- **List Profiles**: `sshmanager list` or `sshmanager ls`
- **Delete Profile**: `sshmanager delete <name>`
- **Connect**: `sshmanager connect <name>` (starts an ssh session)
- **Auth Google**: `sshmanager auth` (log in to Google Drive)
- **Settings**: `sshmanager setting` (turn auto-sync on or off)
- **Sync Manually**: `sshmanager sync` (works even when auto-sync is off)
- **Share Access**: `sshmanager share <name> [-link 15m] [-cert 4h]` (prints a one-time link, see [Sharing Temporary Access](sharing.md))
- **Cancel a Share**: `sshmanager unshare <id or link>`

Examples:

- Add a profile: `sshmanager add`
- Connect to "myserver": `sshmanager connect myserver`
- Enable sync: `sshmanager setting` (answer `y`)

## Master Password

Each command that reads the vault asks for the master password once. Saving reuses that password, so you are not asked again. A new vault asks for a new password twice. A wrong password never changes the vault.

## Vault Upgrade (One Way)

The vault now uses 600,000 PBKDF2 iterations. Older vaults still open, and they are upgraded the next time they are saved. Binaries from before this change cannot open an upgraded vault, including the copy on Drive.

Before you use the new binary on real data:

```
cp -a ~/.sshmanager ~/.sshmanager.backup
```

## Upgrading From an Older Version

Older versions could leave private key files in `/tmp`. Check for leftovers and delete them:

```
ls /tmp/sshmanager_key_*.pem
```

The current version removes its key file after each connection.
