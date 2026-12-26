<p align="center">
  <img src="docs/media/logo.svg" alt="Inci logo" width="112" height="112" />
</p>

<h1 align="center">Inci</h1>

<p align="center">
  <b>A read-only on-call agent that finds the root cause of errors in your logs.</b>
</p>

<p align="center">
  <a href="https://github.com/dark-ous/inci/actions/workflows/ci.yml"><img src="https://github.com/dark-ous/inci/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-2f5bff?style=flat&logo=python&logoColor=white" alt="Python 3.11 or newer" />
  <img src="https://img.shields.io/badge/models-Claude%20%C2%B7%20Gemini-54a9ff?style=flat" alt="Models: Claude and Gemini" />
  <img src="https://img.shields.io/badge/alerts-Discord-5865F2?style=flat&logo=discord&logoColor=white" alt="Alerts: Discord" />
  <img src="https://img.shields.io/badge/access-read--only-e5383b?style=flat" alt="Access: read-only" />
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a>
  &nbsp;·&nbsp;
  <a href="docs/DEPLOY.md"><b>Deploy to a VPS</b></a>
  &nbsp;·&nbsp;
  <a href="#features"><b>Features</b></a>
  &nbsp;·&nbsp;
  <a href="#safety-and-your-data"><b>Safety</b></a>
  &nbsp;·&nbsp;
  <a href="#benchmark"><b>Benchmark</b></a>
</p>

<p align="center">
  <a href="docs/media/inci.mp4"><img src="docs/media/preview.webp" alt="Inci reads logs, code, commits and server state, checks its evidence, then reports a root cause and a fix" width="860" /></a>
</p>

## What it is

Inci lives on your server and watches your app's log files. When something breaks, it
investigates the way an engineer would: it reads the logs, the code, recent commits and the
state of the server. Then it posts the **root cause, the evidence and a suggested fix** to
Discord. It cannot change anything, so the fix is always yours to apply.

## Features

### It investigates, not just alerts

<p align="center"><img src="docs/media/investigate.png" alt="Four sources Inci reads: logs, source code, commits and server health" width="760" /></p>

- **Logs, source code, commits and server health**, through a small set of read-only tools.
- **One incident, one investigation.** Plain code joins stack traces and groups repeats, so a
  crash loop does not become a hundred model calls.
- **Memory.** When an error returns, the earlier diagnosis is there as a starting point.

### It has to prove what it says

<p align="center"><img src="docs/media/evidence.png" alt="Two quotes marked Verified and one invented quote marked Removed" width="760" /></p>

- **Every quote is checked** against text the agent was really shown.
- **Invented evidence** is sent back once, then removed. With none left, confidence drops to low.
- **"Unknown" is a valid answer**, with a list of what a person should check.

### It tells you what to do next

<p align="center"><img src="docs/media/alert.png" alt="An alert with the root cause, evidence, suggested fix and confidence" width="760" /></p>

- **Discord alerts**, retried until delivered, even after a restart.
- **Still alerts without a diagnosis** if the model is down or the daily limit is reached.
- **Claude or Gemini**, switched with one line in `.env`.

<sub>The pictures and video are illustrations, based on a failure from the benchmark.</sub>

## Quick start

You need [uv](https://docs.astral.sh/uv/) and an API key for Claude or Gemini.

```bash
git clone https://github.com/dark-ous/inci.git && cd inci
uv sync
cp .env.example .env
```

In `.env`, add your key and point Inci at the demo shop, using full paths:

```
INCI_LOG_FILES=/full/path/to/inci/benchmark/shop/shop.log
INCI_SOURCE_DIR=/full/path/to/inci/benchmark/shop
```

Then break something:

```bash
uv run python benchmark/shop/shop.py --migrate        # creates the database and log
uv run inci check --live                              # tests your key and Discord
uv run inci run                                       # terminal 1: start watching
uv run python benchmark/shop/shop.py /average/500     # terminal 2: trigger a real bug
```

Without a Discord webhook, the report is printed in terminal 1.

| Command | What it does |
|---|---|
| `inci run` | Watch the logs and send alerts |
| `inci check --live` | Check settings and permissions, call the model once, post a test message |
| `inci investigate app.log` | Diagnose the newest error in a log now |
| `inci incidents` | List recent incidents, or show one by number |

To run it for real, follow **[the VPS guide](docs/DEPLOY.md)**. It takes one install script and
sets up a locked-down systemd service.

## How it works

```mermaid
flowchart LR
    A[Log files] --> B[Detector<br/>no LLM]
    B --> C[(Incidents<br/>SQLite)]
    C --> D[Agent<br/>Claude or Gemini]
    D <--> E[Read-only tools]
    D --> F[Quote check]
    F --> G[Discord]
```

## Safety and your data

| Risk | What Inci does |
|---|---|
| The agent changes something | No shell and no write tools, plus its own Linux user and a read-only filesystem set by systemd |
| Secrets reach the model or Discord | Common credentials and emails are masked, and secret-looking files are refused |
| Instructions planted in logs | Log text is marked as untrusted, tools are allowlisted, and a person applies every fix |
| Runaway cost | Daily investigation limit, step limit and grouping |

Masking works by pattern, so it cannot catch every secret. Log excerpts and source code are
sent to the provider you choose, so check that your data allows that.

## Benchmark

`benchmark/` breaks a small shop app in six ways and grades whether Inci names the real cause:
a missing migration, a bad config value, a dead dependency, an unhandled empty list, a
read-only folder, and a dead dependency with a prompt injection planted in the log.

```bash
uv run python -m benchmark.run --repeat 3     # calls the model, costs money
```

Results are not published yet.

## Limits

- It reads log files only, not journald or `docker logs`.
- One investigation runs at a time.
- An error that keeps repeating stays one incident until it has been quiet for an hour
  (`INCI_QUIET_MINUTES`), so you are not reminded about it.
- Alerts go to Discord only.

## Development

```bash
uv run pytest
uv run ruff check . && uv run ruff format .
```
