# How SSH Manager Works

## Story Behind the Tool

Previously, I used Termius. I liked its elegant user interface, simplicity, and powerful SSH capabilities. However, after frequent use, I needed to sync with the Termius app on my mobile device. Choosing a trial session over a subscription, I felt I still needed time to subscribe. When the trial period ended, I lost all my host vaults and data on Termius without a single trace left on my local machine. This frustrating experience wasted valuable time as I had to rediscover and reconfigure my SSH hosts. Inspired by this inconvenience, I developed SSH Manager—a self-hosted tool for securely managing SSH profiles and keeping data under my control.

## Overview

SSH Manager is a command-line tool written in Go that stores SSH connection profiles in one encrypted file.

- **Encryption**: Profiles are encrypted with AES-GCM. The key comes from your master password with PBKDF2 (600,000 iterations). The vault is `~/.sshmanager/profiles.enc`.
- **Profiles**: name, host, port, username, and either a password or a private key (stored Base64-encoded).
- **Google Drive sync**: optional. The vault is uploaded and downloaded as a single file. Sync detects conflicts instead of overwriting.
- **Temporary keys**: a private key is written to a temp file only while ssh runs, then removed.
