# Deploying Inci on a VPS

Inci runs on the same server as your app, as its own locked-down user. You need a Linux
server with systemd and Python 3.11 or newer (Ubuntu 24.04 and Debian 12 both qualify).
The service opens no ports; it only makes outgoing HTTPS requests, and SMTP if you choose email.

## 1. Install

```bash
sudo apt update && sudo apt install -y git acl python3-venv
git clone https://github.com/dark-ous/inci.git && cd inci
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
| `DISCORD_WEBHOOK_URL` | Discord: Server Settings > Integrations > Webhooks. For others, see [Alert channels](#alert-channels) |
| `INCI_LOG_FILES` | For example `/var/log/myapp/*.log,/var/log/nginx/error.log`. Can stay empty if you only use journald, services or containers |
| `INCI_SOURCE_DIR` | Optional but recommended: your app's folder |
| `INCI_JOURNAL_UNITS` | Optional: units that log to journald. See [journald](#journald) |
| `INCI_SERVICES` | Optional: services to watch for failures and restarts, for example `myapp.service` |

The file is readable by root only. To cap what Inci spends, set
`INCI_MAX_COST_PER_DAY=5` (US dollars per UTC day). Alerts still arrive after that, without a
diagnosis. It relies on estimated prices, so set a spending limit in your provider's console as well.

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
sudo inci stats                                  # accuracy, cost and noise
sudo inci ui                                     # the same in a web page, see below
git pull && sudo deploy/install.sh               # update
```

## Web page

`sudo inci ui` serves a read-only page on port 8765 of the server until you press Ctrl+C. Only the
server itself can reach it, so open a tunnel from your own computer, then visit
<http://127.0.0.1:8765>:

```bash
ssh -N -L 8765:127.0.0.1:8765 you@your-server
```

The page has no login. While it runs, other users of the server can open it too. Inci refuses to
listen on a public address unless you add `--allow-remote`; only do that behind a firewall or VPN.

## Alert channels

Set up any number of these in `/etc/inci/inci.env`. Each alert goes to all of them.

| Channel | Settings |
|---|---|
| Discord | `DISCORD_WEBHOOK_URL` |
| Slack | `SLACK_WEBHOOK_URL`, from an app with [incoming webhooks](https://api.slack.com/messaging/webhooks) |
| Telegram | `TELEGRAM_BOT_TOKEN` from @BotFather and `TELEGRAM_CHAT_ID`. Write to the bot once, or add it to the group |
| Email | `INCI_SMTP_HOST`, `INCI_SMTP_PORT`, `INCI_SMTP_USER`, `INCI_SMTP_PASSWORD`, `INCI_SMTP_FROM`, `INCI_SMTP_TO` and `INCI_SMTP_TLS`: `starttls`, `ssl` (port 465) or `none` |
| PagerDuty | `PAGERDUTY_ROUTING_KEY`, the integration key of an Events API v2 integration |
| Your own program | `INCI_WEBHOOK_URL`, and `INCI_WEBHOOK_SECRET` to sign requests |

`sudo inci check --live` sends a test to each one. For PagerDuty it only tests that the key is
accepted, so nobody is paged.

Your own program gets a JSON document whose `event` is `incident`, `pull_request`, `digest` or
`test`. With a secret, check the header before you trust it:

```python
expected = "sha256=" + hmac.new(secret.encode(), request_body, hashlib.sha256).hexdigest()
valid = hmac.compare_digest(expected, headers["X-Inci-Signature-256"])
```

Set `INCI_DIGEST_HOURS=24` for a daily summary that also arrives when nothing happened. The first
one comes 24 hours after you switch it on.

## journald

Name the units in `/etc/inci/inci.env`:

```
INCI_JOURNAL_UNITS=myapp.service,worker.service
```

Then let the service read the journal. Run `sudo systemctl edit inci`, and add:

```
[Service]
SupplementaryGroups=systemd-journal
```

This group can read the journal of **every** unit, although Inci only opens the ones you named.
Run `sudo systemctl daemon-reload`, `sudo inci check` and `sudo systemctl restart inci`. Never add
`PrivateUsers=yes` to the service: the group then shows up as `nogroup`, so access through it can
neither be checked nor relied on.

Messages with the priority `err` or worse count as errors, even if they do not say so. Reading
starts at the first run, and continues where it stopped after a restart.

`INCI_SERVICES` needs no group. Inci asks systemd every 5 seconds, and alerts when a service fails,
crashes, runs out of memory or is restarted.

## Docker logs

Never give Inci the Docker socket: that is the same as giving it root. Start the small filter
instead. It allows two things, listing containers and reading their logs, and only this server
can reach it.

```bash
sudo docker compose -f deploy/docker/compose.yml up -d
```

Then choose containers by name in `/etc/inci/inci.env`:

```
INCI_DOCKER_CONTAINERS=shop-*,worker
```

Inci also reports a container that crashes or keeps restarting. Every program on the server can
reach the filter, so on a shared server other users could read container logs through it.

## Kubernetes logs

Create an account that can read pods, their logs and events in one namespace, here `shop`:

```bash
kubectl apply -n shop -f deploy/k8s/reader.yaml
kubectl get secret -n shop inci-reader-token -o jsonpath='{.data.token}' | base64 -d \
    | sudo sh -c 'umask 027; cat > /etc/inci/k8s-token; chgrp inci /etc/inci/k8s-token'
kubectl get secret -n shop inci-reader-token -o jsonpath='{.data.ca\.crt}' | base64 -d \
    | sudo tee /etc/inci/k8s-ca.crt > /dev/null
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'   # the API address
```

Then in `/etc/inci/inci.env`:

```
INCI_K8S_PODS=shop/*
INCI_K8S_API_URL=https://the-address-from-above:6443
INCI_K8S_TOKEN_FILE=/etc/inci/k8s-token
INCI_K8S_CA_FILE=/etc/inci/k8s-ca.crt
```

To add a second namespace, here `billing`, let the same account read it, then set
`INCI_K8S_PODS=shop/*,billing/*`:

```bash
kubectl create role inci-reader -n billing --verb=get,list --resource=pods,pods/log,events
kubectl create rolebinding inci-reader -n billing --role=inci-reader \
    --serviceaccount=shop:inci-reader
```

`sudo inci check` shows the containers Inci can see, and warns if its access allows more than
reading.

## AI reading

By default, rules find the errors. Set `INCI_READING=both` to have the model also read new log
lines every 15 minutes and report trouble that never says ERROR, or `agent` to skip the rules.
Each reading sends at most about 60,000 characters. `INCI_SCAN_MINUTES`,
`INCI_MAX_SCANS_PER_DAY` and `INCI_SCAN_MODEL` (a cheaper model just for reading) control the
cost.

## Your own rules

The installer creates `/etc/inci/rules/example.md`. Edit it, or add more `.md` files, then set
`INCI_RULES_DIR=/etc/inci/rules` in `/etc/inci/inci.env` and restart Inci once. Later edits to
the files apply on their own. Do not put passwords in them, because they are sent to the model.

Keep the folder writable by root only: whoever can edit it can silence alerts.

## Feedback from Discord

`sudo inci feedback 12 right` always works. To use ✅ and ❌ reactions as well:

1. Create an application at [discord.com/developers](https://discord.com/developers), open
   **Bot**, and copy its token into `DISCORD_BOT_TOKEN` in `/etc/inci/inci.env`.
2. Under **OAuth2 > URL Generator**, choose `bot`, tick only **View Channels** and **Read Message
   History**, and open the link to invite it. If the alert channel is private, add the bot to it.
3. Run `sudo inci check --live`, then restart Inci.

Reactions are read every 5 minutes, for a week after each alert. Anyone who can react in the
channel can vote.

## Draft pull requests

Once a repository is connected, Inci opens a draft pull request after an alert, if it is highly
confident and code can fix the problem. It works through GitHub, so the code on the server does
not change. Each error gets one pull request, and at most 5 are opened a day.

1. On GitHub, create a [fine-grained token](https://github.com/settings/personal-access-tokens)
   for **only this repository**, with **Contents** and **Pull requests** set to read and write.
2. In `/etc/inci/inci.env`, set `INCI_SOURCE_DIR`, `INCI_GITHUB_REPO=owner/name` and
   `INCI_GITHUB_TOKEN`. If your source folder is not the top of the repository, set
   `INCI_GITHUB_FOLDER` too.
3. Protect your main branch on GitHub, because a token that can create branches could also push
   to it.
4. Run `sudo inci check --live`, then `sudo systemctl restart inci`.

Python, JSON and TOML changes must parse before a draft is opened. JavaScript and Go are checked as
well if `node` or `gofmt` is installed on the server.

Nobody has read an automatic draft before it is opened. So its commit says `[skip ci]`, and your
checks do not run on it until you push a commit to the branch. Text in a public repository does
not mention what happened on the server, but still look at what gets posted at first.

### Approve each one first

Set `INCI_AUTO_PR=off`. Then `sudo inci pr 12` shows you the diff and asks before it sends
anything. You can also keep the token away from the service that runs all day: put
`INCI_GITHUB_TOKEN` in `/etc/inci/github.env` (owned by root, mode 600) instead. Only `inci pr`
reads that file.

## Know when the server itself is down

Inci cannot report its own server dying. Create a free check at a service such as
[healthchecks.io](https://healthchecks.io) and set `INCI_HEARTBEAT_URL`. Inci
pings it every minute, also during an investigation. Allow about 5 minutes of grace, because a
ping can be late while an alert channel is slow to answer.

## Uninstall

```bash
sudo systemctl disable --now inci
sudo docker compose -f deploy/docker/compose.yml down     # if you started the filter
sudo rm -r /opt/inci /etc/inci /var/lib/inci /etc/systemd/system/inci.service /usr/local/bin/inci
sudo rm -rf /etc/systemd/system/inci.service.d     # if you used "systemctl edit"
sudo setfacl -R -x u:inci -x d:u:inci /var/log/myapp /srv/myapp
sudo userdel inci
```
