# SSH Manager

SSH Manager is a self-hosted command-line tool that stores your SSH profiles in one encrypted file. It can sync that file to Google Drive and share temporary server access through a one-time link.

## Prerequisites

- Go 1.25.3 or newer (to build)
- `openssh-client`, and `sshpass` for password-based profiles

## Clone and Build

```
git clone https://github.com/mhdramadhanarvin/sshmanager.git
cd sshmanager
go build -o sshmanager .
```

Optionally, install it so you can run `sshmanager` from anywhere:

```
sudo mv sshmanager /usr/local/bin/
```

## Run

```
./sshmanager add               # save a server
./sshmanager list              # show saved servers
./sshmanager connect <name>    # start an ssh session
```

Other commands are `edit`, `delete`, `setting`, `auth`, `sync`, `share` and `unshare`. See [Usage](docs/usage.md), or run `./sshmanager` without arguments to print the list.

Your data is stored in `~/.sshmanager`.

## Test

```
go test ./...
```

## Before Upgrading

Saving with this version upgrades an older vault, and older binaries cannot open it afterwards. Back up first:

```
cp -a ~/.sshmanager ~/.sshmanager.backup
```

See [Vault Upgrade](docs/usage.md#vault-upgrade-one-way) for details.

## Documentation

- [Usage](docs/usage.md): all commands, the master password and upgrading
- [Google Drive sync](docs/google-drive.md): setup and conflicts
- [Sharing temporary access](docs/sharing.md): Worker setup and security limits. Read it before you share, because the recipient gets a full shell.
- [How it works](docs/how-it-works.md): encryption, storage and why this tool exists
