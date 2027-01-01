# Google Drive Sync

## Setup

1. In Google Cloud Console, create an OAuth client of type **Desktop app**.
2. Export its credentials:

   ```
   export GOOGLE_CLIENT_ID=your-client-id
   export GOOGLE_CLIENT_SECRET=your-client-secret
   ```

3. Run `sshmanager auth`. It prints a link. Open it in your browser and approve access.

If you run this on a remote machine, the browser is on another machine. The login listens on a random port on `127.0.0.1`, and that port is in the link (`redirect_uri`). Forward it from your computer, for example `ssh -L <port>:127.0.0.1:<port> user@remote`, then open the link.

If your OAuth app stays in "Testing" status, Google refresh tokens expire after 7 days. Run `sshmanager auth` again when sync asks you to.

## Sync and Conflicts

- With auto-sync on, `add`, `edit` and `delete` sync before they read the vault, and sync again after they save. `list` and `connect` sync only if the local vault is missing or empty.
- If the local vault and the Drive copy both changed since the last sync, sync asks you to keep `local`, keep `remote`, or cancel. Anything other than `local` or `remote` cancels and changes nothing.
- The copy you do not keep is saved to `~/.sshmanager/profiles.enc.bak`. Check it before you delete it.
- Two devices that sync at the exact same moment can still race. Sync one device at a time.
