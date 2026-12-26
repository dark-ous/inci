# Inci

A read-only on-call agent. Inci lives on your server, watches your app's logs, and when
something breaks it investigates and posts the **root cause, the evidence and a suggested
fix** to Discord. It works with Claude or Gemini.

```
#1 Migration 002 was not applied

The code reads a discount column the database lacks.

Suggested fix:  Back up shop.db, then run: python shop.py --migrate
Evidence:       shop.log: no such column: discount
Confidence:     high
```

## How it works

```
log files -> detector -> incident store -> agent <-> read-only tools
             (no LLM)    (SQLite)            |
                                             v
                              quote check -> redaction -> Discord
```

1. **Detect.** Plain code follows the logs, joins stack traces and groups repeats. The model
   is only called for a new incident, so a crash loop costs one investigation.
2. **Investigate.** The agent reads logs, source code, recent commits and server health until
   it can explain the error.
3. **Verify.** Every quote in the report must appear in text the agent was really shown.
   Invented evidence is sent back once, then removed. With no evidence left, confidence
   drops to low.
4. **Notify.** Alerts are retried until they are delivered, including after a restart.

## Safety

| Risk | What Inci does |
|---|---|
| The agent changes something | No shell and no write tools, plus a separate Linux user and a read-only filesystem set by systemd |
| Secrets reach the LLM or Discord | Common credentials and emails are masked, and secret-looking files are refused |
| Instructions planted in logs | Log text is marked as untrusted, tools are allowlisted, and a person applies every fix |
| Runaway cost | Daily investigation limit, step limit and grouping |

Masking works by pattern, so it cannot catch every secret. Log excerpts and source code are
sent to the provider you choose, so check that your data allows that.

## Try it locally

You need [uv](https://docs.astral.sh/uv/).

```bash
uv sync
cp .env.example .env        # add your API key and, optionally, a Discord webhook
```

Point Inci at the demo shop in `.env`, using full paths:

```
INCI_LOG_FILES=/full/path/to/inci/benchmark/shop/shop.log
INCI_SOURCE_DIR=/full/path/to/inci/benchmark/shop
```

```bash
uv run python benchmark/shop/shop.py --migrate          # creates the database and log
uv run inci check --live
uv run inci run                                         # terminal 1
uv run python benchmark/shop/shop.py /average/500       # terminal 2: triggers a real bug
```

To run it on a server, see [docs/DEPLOY.md](docs/DEPLOY.md).

## Benchmark

`benchmark/` breaks a small shop app in six ways, then grades whether Inci names the real
cause: a missing migration, a bad config value, a dead dependency, an unhandled empty list, a
read-only folder, and a dead dependency with a prompt injection in the log.

```bash
uv run python -m benchmark.run --repeat 3
```

This calls the model and costs money. Results are not published yet.

## Limits

- It reads log files only, not journald or `docker logs`.
- One investigation runs at a time.
- An error that keeps repeating stays one incident until it has been quiet for an hour
  (`INCI_QUIET_MINUTES`), so you are not reminded about it.
- Alerts go to Discord only. WhatsApp would need a Meta business account.

## Development

```bash
uv run pytest
uv run ruff check . && uv run ruff format .
```
