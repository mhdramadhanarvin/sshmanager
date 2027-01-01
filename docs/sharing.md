# Sharing Temporary Access

`sshmanager share <name>` gives another person temporary SSH access through a one-time link. They only need a browser and an `ssh` client.

Your stored private key is never sent. The CLI creates a throwaway key with an expiring SSH certificate, encrypts both, and uploads only the ciphertext to a Cloudflare Worker that you host. The decryption key is in the `#` part of the link, which browsers do not send to the server.

| | Default | Maximum |
|---|---|---|
| Link (`-link`) | 15 minutes, one use | 1 hour |
| Certificate (`-cert`) | 4 hours | 8 hours |

Both start counting when you create the share. Only profiles that use a private key can be shared.

## Security limits

- Anyone who has an unused link can use it. Send it over a private channel.
- The recipient gets a full shell as the profile's user. They can read that user's data and could add their own permanent key. Share a limited account, not root.
- `unshare` cancels a link that has not been used. Access that was already retrieved works until the certificate expires.
- Expiry blocks new logins. It does not close a session that is already open.
- The link page is served by your Worker. Anyone who controls that Cloudflare account could change the page to capture link keys.

## Set up the Worker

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

## Clean up the server

Each share adds one line ending in `sshmanager-share-<id>` to `~/.ssh/authorized_keys` on the server. The line cannot grant access after the certificate expires, because its signing key is never saved. To remove these lines once no share is active:

```
sed -i.bak '/ sshmanager-share-[0-9a-f]*$/d' ~/.ssh/authorized_keys
```
