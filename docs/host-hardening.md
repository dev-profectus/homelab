# Host Hardening: SSH and Samba

Two settings that are easy to believe and hard to notice when they are not in force. Every address
below is a placeholder.

## SSH

The `base_hardening` role writes [`00-hardening.conf`](../ansible/roles/base_hardening/templates/00-hardening.conf.j2)
and then reads `sshd -T`, so the run fails if another file overrides it. By hand, start from
[`99-hardening.conf.example`](../scripts/sshd/99-hardening.conf.example).

| Setting | Why |
| :--- | :--- |
| `X11Forwarding no` | A server with no desktop has no use for it, and it exposes the client's display. |
| `AllowAgentForwarding no` | Root on the server could otherwise use your keys for as long as you are connected. |
| `MaxAuthTries 3` | Fewer guesses per connection. Offer only the right key (`IdentitiesOnly yes`), or a full agent runs out first. |

`sshd` keeps the **first** value it reads. A `99-` file does not override `50-cloud-init.conf`:
check with `sudo sshd -T`, not by reading the file you wrote. Keys are covered in
[ssh-fido2-hardening.md](ssh-fido2-hardening.md).

## Samba behind UFW

Allow SMB (TCP 445) from the home network and through the Tailscale interface, nothing else:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 445 proto tcp comment 'Samba LAN'
sudo ufw allow in on tailscale0 to any port 445 proto tcp comment 'Samba Tailscale'
```

Adding narrow rules does not close a broad one that is already there. List them and delete any
that allow Samba from `Anywhere` (also the `Anywhere (v6)` twin):

```bash
sudo ufw status numbered
sudo ufw delete allow Samba
sudo ufw delete allow 445/tcp
```

Add the narrow rules first, and keep an SSH session open while you change the firewall. The role
does both steps with `lan_cidr` and `tailscale_cidr`.
