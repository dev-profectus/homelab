# Hardware-Backed SSH with FIDO2 (`ed25519-sk`)

Goal: SSH into the server only with a key whose private half never leaves a physical FIDO2 token, with no password or legacy on-disk keys left as a fallback.

The `base_hardening` role already allows only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` ([`00-hardening.conf.j2`](../ansible/roles/base_hardening/templates/00-hardening.conf.j2)). Requires OpenSSH ≥ 8.3 on client and server (8.2 for non-resident keys) and a FIDO2 token with a PIN set.

## 1. Generate two resident keys (daily + backup)

Enrol **two** tokens: one for daily use and a backup stored separately (different physical location). Losing the only token would otherwise lock you out.

```sh
# Daily token
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O application=ssh:homelab -C "homelab-daily" -f ~/.ssh/id_ed25519_sk_daily

# Backup token (swap tokens, repeat)
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O application=ssh:homelab -C "homelab-backup" -f ~/.ssh/id_ed25519_sk_backup
```

- `-O resident` stores the key handle on the token, so a new machine can recover it with `ssh-keygen -K` (no file to copy around).
- `-O verify-required` demands the token PIN (or biometric) **and** a touch on every login, not just presence.
- The files written to `~/.ssh` are only handles: useless without the physical token.

## 2. Authorise both public keys on the server

```sh
cat ~/.ssh/id_ed25519_sk_daily.pub ~/.ssh/id_ed25519_sk_backup.pub \
  | ssh <user>@<server> 'cat >> ~/.ssh/authorized_keys'
```

On OpenSSH ≥ 8.9, prefix each line with `verify-required` in `authorized_keys` so the server also rejects assertions made without PIN/biometric:

```text
verify-required sk-ssh-ed25519@openssh.com AAAA... homelab-daily
verify-required sk-ssh-ed25519@openssh.com AAAA... homelab-backup
```

## 3. Lock down `sshd`

```text
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com
```

Narrowing `PubkeyAcceptedAlgorithms` to the `-sk` algorithm is the last step, done only after **both** tokens have been tested. Validate and reload while keeping the current session open:

```sh
sudo sshd -t && sudo systemctl reload ssh
ssh -i ~/.ssh/id_ed25519_sk_backup <user>@<server> true   # test from a second terminal
```

## 4. Remove legacy on-disk keys

On the **server**, delete every non-`sk-` line from `~/.ssh/authorized_keys` (and from `/root/.ssh/authorized_keys` if present):

```sh
grep -v '^\(verify-required \)\?sk-ssh-ed25519@openssh.com ' ~/.ssh/authorized_keys   # must print nothing
```

On each **client**, delete the old software keys and their agent entries:

```sh
ssh-add -D
rm ~/.ssh/id_ed25519 ~/.ssh/id_ed25519.pub   # and any id_rsa / id_ecdsa
```

Point `~/.ssh/config` explicitly at the token handles (`IdentityFile ~/.ssh/id_ed25519_sk_daily`, `IdentitiesOnly yes`).

## Recovery

- New client: plug in a token and run `ssh-keygen -K` to re-export the resident handles.
- Lost token: log in with the backup, remove the lost key's line from `authorized_keys`, enrol a replacement.
- Keep a console/out-of-band path (physical keyboard) for the case where both tokens are unavailable.
