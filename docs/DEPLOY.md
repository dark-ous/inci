# Deploying Inci on a VPS

Inci runs on the same server as your app, as its own locked-down user. You need a Linux
server with systemd and Python 3.11 or newer (Ubuntu 24.04 and Debian 12 both qualify).
It opens no ports; it only makes outgoing HTTPS requests.

## 1. Install

```bash
sudo apt update && sudo apt install -y git acl python3-venv
git clone https://github.com/YOUR-NAME/inci.git && cd inci
sudo deploy/install.sh
```

This creates the `inci` user, puts the code in `/opt/inci` (owned by root), and installs the
service without starting it.

## 2. Add your tokens

```bash
sudo nano /etc/inci/inci.env
```

| Setting | Where to get it |
|---|---|
| `INCI_PROVIDER` | `claude` or `gemini` |
| `ANTHROPIC_API_KEY` | [platform.claude.com](https://platform.claude.com), if you chose Claude |
| `GEMINI_API_KEY` | [aistudio.google.com](https://aistudio.google.com), if you chose Gemini |
| `DISCORD_WEBHOOK_URL` | Discord: Server Settings > Integrations > Webhooks |
| `INCI_LOG_FILES` | For example `/var/log/myapp/*.log,/var/log/nginx/error.log` |
| `INCI_SOURCE_DIR` | Optional but recommended: your app's folder |
| `INCI_SERVICES` | Optional: for example `myapp.service` |

The file is readable by root only. Set a spending limit in your provider's console as well.

## 3. Grant read access

```bash
sudo deploy/grant-read.sh /var/log/myapp /srv/myapp
```

This uses ACLs, so your app's own permissions do not change. New files inherit the access.
If a log becomes unreadable after rotation, logrotate is probably creating it with mode
`0600`; use `create 0640` in its config.

**Do not** add `inci` to the `docker`, `sudo` or `adm` groups. Docker access is root access.

## 4. Check, then start

```bash
sudo inci check --live
sudo systemctl enable --now inci
```

Fix every `FAIL` and look into each `warn` first.

## Everyday commands

```bash
sudo journalctl -u inci -f                       # what Inci is doing
sudo inci incidents                              # recent incidents
sudo inci incidents 12                           # one report
sudo inci investigate /var/log/myapp/app.log     # diagnose the newest error now
git pull && sudo deploy/install.sh               # update
```

## Apps in Docker

Inci reads files, and it should not have the Docker socket. Have the app write its log to a
mounted folder, for example `-v /var/log/myapp:/app/logs`, then use that path.

## Know when the server itself is down

Inci cannot report its own server dying. Create a free check at a service such as
[healthchecks.io](https://healthchecks.io) and set `INCI_HEARTBEAT_URL`. Allow at least 15
minutes of grace, because the ping waits while an investigation is running.

## Uninstall

```bash
sudo systemctl disable --now inci
sudo rm -r /opt/inci /etc/inci /var/lib/inci /etc/systemd/system/inci.service /usr/local/bin/inci
sudo setfacl -R -x u:inci -x d:u:inci /var/log/myapp /srv/myapp
sudo userdel inci
```
