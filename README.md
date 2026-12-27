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
  <img src="https://img.shields.io/badge/alerts-Discord%20%C2%B7%20Slack%20%C2%B7%20Telegram%20%C2%B7%20email%20%C2%B7%20PagerDuty-5865F2?style=flat" alt="Alerts: Discord, Slack, Telegram, email and PagerDuty" />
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

Inci lives on your server and watches your app's logs: files, journald, Docker or Kubernetes.
When something breaks, it investigates the way an engineer would: it reads the logs, the code,
recent commits and the state of the server. Then it posts the **root cause, the evidence and a
suggested fix** to Discord, Slack, Telegram, email or PagerDuty. It cannot change your server, so
the fix is always yours to apply.

## Features

### It investigates, not just alerts

<p align="center"><img src="docs/media/investigate.png" alt="Four sources Inci reads: logs, source code, commits and server health" width="760" /></p>

- **Logs, source code, commits and server health**, through a small set of read-only tools. It can
  follow a trace id through every log, see which commits changed a file, and check open ports,
  containers and services.
- **One incident, one investigation.** Plain code joins stack traces and groups repeats, so a
  crash loop does not become a hundred model calls.
- **Stack traces and JSON.** Python, Node.js, Java, Kotlin, Go and Rust traces are kept whole,
  and JSON log lines are unpacked, including the trace inside them.
- **systemd services.** Inci notices when a service fails, crashes, runs out of memory or is
  restarted, even if it logs nothing.
- **One outage, one alert.** When many different errors start at once, the first is investigated
  for all of them and its alert lists the rest.
- **Memory.** Each alert says if the error is new or came back. If it came back, the earlier
  diagnosis is there as a starting point.

### It reads logs the way you choose

Set `INCI_READING` in `.env`:

| Mode | How problems are noticed | Good for |
|---|---|---|
| `rules` (default) | Plain code finds errors and stack traces | Instant alerts, with no model calls until something breaks |
| `agent` | Skips the rules: the model reads new lines every 15 minutes | Logs the rules do not understand |
| `both` | Rules at once, plus the model on a schedule | Also catching trouble that never says ERROR |

Similar lines are grouped before the model reads them, and readings have their own daily limit.

### It follows your rules

Write rules in plain English, in as many `.md` files as you like, and set `INCI_RULES_DIR` to
their folder:

```markdown
## Always report
- Payments that are declined several times in a row, even if they are logged as INFO.

## Never report
- Errors caused only by health checks to `/health`.

## When you investigate
- Check the newest commits first.
```

- **No restart needed.** The files are read again each time. Start from [the example](rules/example.md).
- **Ignoring needs a reason.** The agent must quote your rule, and code checks that the quote is
  real. `inci incidents` still lists what was ignored, and why.
- **New kinds of alerts need the AI reader** (`both` or `agent`). In `rules` mode the built-in
  detector decides what to look at, and your files can only ignore errors or guide the agent.

### It has to prove what it says

<p align="center"><img src="docs/media/evidence.png" alt="Two quotes marked Verified and one invented quote marked Removed" width="760" /></p>

- **Every quote is checked** against text the agent was really shown.
- **Invented evidence** is sent back once, then removed. With none left, confidence drops to low.
- **"Unknown" is a valid answer**, with a list of what a person should check.

### It tells you what to do next

<p align="center"><img src="docs/media/alert.png" alt="An alert with the root cause, evidence, suggested fix and confidence" width="760" /></p>

- **Draft pull requests.** Once you connect a repository, Inci opens a draft with a small fix
  when it is sure of the cause and code can solve it. Nothing is merged without you. Prefer to
  approve first? Set `INCI_AUTO_PR=off` and run `inci pr 12`.
- **Alerts where you are**: Discord, Slack, Telegram, email, PagerDuty and your own webhook, all at
  once if you like. A channel that is down is tried again for about a day, even after a restart,
  and the others do not get the alert twice. If no channel can take an alert, `inci incidents`
  lists it as `unsent`.
- **A digest**, if you set `INCI_DIGEST_HOURS`: new incidents, what your rules ignored and what the
  models cost, or "All quiet".
- **Alerts stay current.** On Discord, the message is updated in place when the error keeps
  repeating, a draft pull request is opened or someone reviews the diagnosis. This needs no bot.
- **Still alerts without a diagnosis** if the model is down or a daily limit is reached,
  including your own limit in dollars (`INCI_MAX_COST_PER_DAY`).
- **A backup model** takes over when the main one is overloaded, slow or out of quota.
- **Claude or Gemini**, switched with one line in `.env`.

### It learns when it was wrong

React with ✅ or ❌ on a Discord alert, or say what the cause really was:

```bash
inci feedback 12 wrong "the cache was full, not the database"
```

The next time that error appears, the agent sees your correction. `inci stats` shows how often
diagnoses were right, by confidence and by model. It also shows the tokens used, the estimated cost,
what your rules silenced, and which errors and logs make the most noise.

### You can look inside

`inci ui` opens a small web page on your computer with every incident, its evidence, how often
diagnoses were right and what they cost today. It updates by itself, can only read, and needs
nothing extra installed. On a server, reach it through [an SSH tunnel](docs/DEPLOY.md#web-page).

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
uv run inci check --live                              # tests your key and channels
uv run inci run                                       # terminal 1: start watching
uv run python benchmark/shop/shop.py /average/500     # terminal 2: trigger a real bug
```

Without an alert channel, the report is printed in terminal 1.

| Command | What it does |
|---|---|
| `inci run` | Watch the logs and send alerts |
| `inci check --live` | Check settings and permissions, call the model once, send a test to each channel |
| `inci investigate app.log` | Diagnose the newest error in a log now |
| `inci incidents` | List recent incidents, or show one by number |
| `inci feedback 12 right` | Say if a diagnosis was `right` or `wrong`, with an optional note |
| `inci stats` | Show how often diagnoses were right, what they cost, and the noisiest errors |
| `inci ui` | Show incidents, accuracy and cost in a local web page |
| `inci pr 12` | Draft a pull request yourself, after you approve the diff |

To run it for real, follow **[the VPS guide](docs/DEPLOY.md)**. It takes one install script and
sets up a locked-down systemd service.

## How it works

<p align="center"><img src="docs/media/how-it-works.png" alt="Logs from files, Docker and Kubernetes go to the rules or the optional AI reader. Repeats become one incident, the agent investigates with read-only tools, its quotes are checked, and the report goes to Discord" width="1000" /></p>

<sub>Not drawn: journald and systemd services are watched too, and Discord is only one of the
[alert channels](docs/DEPLOY.md#alert-channels). To edit the diagram, open [how-it-works.excalidraw](docs/media/how-it-works.excalidraw) at [excalidraw.com](https://excalidraw.com).</sub>

## Safety and your data

| Risk | What Inci does |
|---|---|
| The agent changes something | No shell and no write tools, plus its own Linux user and a read-only filesystem set by systemd |
| Secrets reach the model or an alert | Common credentials, card numbers and emails are masked, and secret-looking files are refused |
| Instructions planted in logs | Log text is marked as untrusted, tools are allowlisted, and a person applies every fix |
| Container access is too powerful | No Docker socket and no `kubectl`. Docker goes through a filter that allows only listing containers and reading logs; Kubernetes uses an account that cannot see secrets or change anything |
| A bad or malicious code change | Pull requests are always drafts, so a person merges them. Changes are small, their syntax is checked, and hidden files such as `.github` are off limits. Automatic drafts skip your CI, so unreviewed code does not run there |
| Log data in a public repository | Pull requests leave out the log lines. Automatic ones in a public repository leave out the root cause as well |
| Runaway cost | Daily limits for investigations, AI readings and dollars, a step limit and grouping |
| The web page shows logs to others | It listens on this computer only unless you insist, opens the database read-only, masks secrets and treats logs as plain text |

Masking works by pattern, so it cannot catch every secret. Log excerpts and source code are
sent to the provider you choose, so check that your data allows that. The `agent` and `both`
modes send samples of ordinary log lines too, not only errors.

## Benchmark

`benchmark/` breaks a small shop app in six ways and grades whether Inci names the real cause:
a missing migration, a bad config value, a dead dependency, an unhandled empty list, a
read-only folder, and a dead dependency with a prompt injection planted in the log.

```bash
uv run python -m benchmark.run --repeat 3     # calls the model, costs money
```

Results are not published yet.

## Limits

- Reading journald needs a group that can read the journal of every unit. Inci itself only opens
  the units you list.
- Inci does not run the code it proposes. Your tests and your review do that.
- Your `.md` rules are followed by a model, so they are not a guarantee. Test important ones.
- In `agent` mode, an error waits for the next reading. Use `both` for instant alerts.
- Container logs, journald and services are checked every 5 seconds. A pod that is deleted between
  two checks can take its last lines with it.
- One investigation runs at a time, while the logs are still being watched. It is cut off after
  about 5 minutes for each model.
- An error that keeps repeating stays one incident until it has been quiet for an hour
  (`INCI_QUIET_MINUTES`), so you are not reminded about it.
- More than five new errors within a minute count as one outage, even if they are unrelated. The
  alert lists them, but only the first is investigated (`INCI_STORM_SECONDS`).
- Only Discord alerts are updated later and can be judged with a reaction. PagerDuty gets
  incidents only, and Inci does not resolve them there.
- A digest is sent once. A channel that is down at that moment misses it, unless all of them are.
- Costs are estimates from a [price list](src/inci/llm/cost.py) in the code, which has to be updated
  by hand. Models that are not in it are shown as unpriced. Your provider's bill is what counts.
- `INCI_MAX_COST_PER_DAY` uses the same estimates, so it cannot count unpriced models. It is checked
  before each piece of work, so the last one can end a little above it, and it does not stop
  commands you run yourself, such as `inci pr`.
- `inci ui` has no login. Other users of the same computer can open the page while it runs.

## Development

```bash
uv run pytest
uv run ruff check . && uv run ruff format .
```

| In `src/inci/` | What is there |
|---|---|
| `sources/` | Reading files, containers, journald and services, and finding errors in them |
| `agent/` | The investigation, its read-only tools, the AI reader and your rules |
| `llm/` | Claude, Gemini and the price list |
| `notify/` | One file for each alert channel, the digest and feedback |
| `pr/` | Proposing a fix and opening the draft on GitHub |
| `web/` | The page behind `inci ui` |

## License

[MIT](LICENSE)
