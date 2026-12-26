"""A tiny shop API that logs to shop.log.

python shop.py --serve 8080        start the server
python shop.py --migrate           apply database migrations
python shop.py /orders /orders/1   handle these requests, then exit
"""

import argparse
import json
import logging
import sqlite3
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).parent
log = logging.getLogger("shop")


def config():
    return json.loads((ROOT / "config.json").read_text())


def database():
    connection = sqlite3.connect(ROOT / "shop.db")
    connection.row_factory = sqlite3.Row
    return connection


def migrate():
    db = database()
    version = db.execute("PRAGMA user_version").fetchone()[0]
    for number, path in enumerate(sorted((ROOT / "migrations").glob("*.sql")), 1):
        if number > version:
            db.executescript(path.read_text())
            db.execute(f"PRAGMA user_version = {number}")
            log.info("applied migration %s", path.name)
    db.close()


def list_orders(minimum=0):
    rows = database().execute("SELECT id, item, price FROM orders WHERE price >= ?", (minimum,))
    return [dict(row) for row in rows]


def average_price(minimum):
    orders = list_orders(minimum)
    return {"average": sum(order["price"] for order in orders) / len(orders)}


def pay(order_id):
    settings = config()
    timeout = float(settings["payment_timeout"])
    body = json.dumps({"order": order_id}).encode()
    with urllib.request.urlopen(settings["payment_url"], body, timeout=timeout) as response:
        return {"paid": response.status == 200}


def invoice(order_id):
    folder = ROOT / config()["invoice_dir"]
    folder.mkdir(exist_ok=True)
    (folder / f"{order_id}.txt").write_text(f"Invoice for order {order_id}\n")
    return {"invoice": f"{order_id}.txt"}


def route(path):
    parts = path.strip("/").split("/")
    if parts == ["orders"]:
        return list_orders()
    if parts[0] == "average":
        return average_price(float(parts[1]))
    if parts[0] == "pay":
        return pay(int(parts[1]))
    if parts[0] == "invoice":
        return invoice(int(parts[1]))
    return {"service": "shop"}


def handle(path, agent="-"):
    log.info("GET %s agent=%s", path, agent)
    try:
        return 200, route(path)
    except Exception:
        log.exception("GET %s failed", path)
        return 500, {"error": "internal error"}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status, body = handle(self.path, self.headers.get("User-Agent", "-"))
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("requests", nargs="*")
    parser.add_argument("--serve", type=int)
    parser.add_argument("--migrate", action="store_true")
    parser.add_argument("--agent", default="-")
    args = parser.parse_args()
    logging.basicConfig(
        filename=ROOT / "shop.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if args.migrate:
        migrate()
    for path in args.requests:
        handle(path, args.agent)
    if args.serve:
        log.info("listening on port %d", args.serve)
        HTTPServer(("127.0.0.1", args.serve), Handler).serve_forever()


if __name__ == "__main__":
    main()
