# Rules for my app

Write in plain English, one rule per line. Edit this file, or add more `.md` files next to it.

## Always report

- Payments that are declined or time out several times in a row, even if they are logged as INFO.
- Background jobs that start but never finish.

## Never report

- Errors caused only by health checks to `/health` or `/ping`.
- Failed logins, unless there are many from one address.

## When you investigate

- Check the newest commits first.
- Never suggest restarting the database as the first step.
