"""HTTP: routing, the request context, static files, the faucet form, the health endpoint."""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from . import __version__, pages, ui
from . import db as store
from .faucet import Refused, client_key
from .html import H

log = logging.getLogger("pqexplorer.web")
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}
CSP = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
FORM_TOKEN_LIFE = 2 * 3600
MAX_FORM = 4096

ROUTES = (
    (re.compile(r"^/$"), pages.home),
    (re.compile(r"^/blocks$"), pages.blocks),
    (re.compile(r"^/pq$"), pages.pq_transactions),
    (re.compile(r"^/block/([0-9a-fA-F]{1,64})$"), pages.block),
    (re.compile(r"^/tx/([0-9a-fA-F]{1,64})$"), pages.transaction),
    (re.compile(r"^/address/([0-9A-Za-z]{1,120})$"), pages.address),
    (re.compile(r"^/mempool$"), pages.mempool),
    (re.compile(r"^/masternodes$"), pages.masternodes),
    (re.compile(r"^/masternode/([0-9a-fA-F]{1,64})$"), pages.masternode),
    (re.compile(r"^/network$"), pages.network),
    (re.compile(r"^/search$"), pages.search),
)


class Assets:
    """Static files, read once, addressed with a hash of their content so that they can be cached for good"""

    def __init__(self):
        self.files = {}
        for name in sorted(os.listdir(STATIC_DIR)):
            kind = STATIC_TYPES.get(os.path.splitext(name)[1])
            if kind:
                with open(os.path.join(STATIC_DIR, name), "rb") as f:
                    data = f.read()
                self.files[name] = (data, kind, hashlib.sha256(data).hexdigest()[:12])

    def path(self, name):
        return f"/static/{name}?v={self.files[name][2]}"


class App:
    def __init__(self, cfg, node, indexer, faucet, db_path):
        self.cfg = cfg
        self.node = node
        self.indexer = indexer
        self.faucet = faucet
        self.db_path = db_path
        self.assets = Assets()
        self.form_key = secrets.token_bytes(32)
        self.local = threading.local()

    def db(self):
        db = getattr(self.local, "db", None)
        if db is None:
            db = store.connect(self.db_path, readonly=True)
            self.local.db = db
        return db

    def release_db(self):
        """Closes the connection of the thread that served a request, when that thread ends"""
        db = getattr(self.local, "db", None)
        if db is not None:
            db.close()
            self.local.db = None

    def form_mac(self, stamp, client):
        return hmac.new(self.form_key, f"{stamp}|{client}".encode(), hashlib.sha256).hexdigest()[:32]

    def form_token(self, client, now=None):
        """A token for the faucet's form, good for a while and for the network address it was given to:
        a page elsewhere cannot hand its visitors a token that it fetched itself"""
        stamp = str(int(time.time() if now is None else now))
        return stamp + "." + self.form_mac(stamp, client)

    def form_token_ok(self, token, client, now=None):
        stamp, _, mac = (token or "").partition(".")
        if not (stamp.isascii() and stamp.isdigit() and len(stamp) < 12):
            return False
        age = (time.time() if now is None else now) - int(stamp)
        return hmac.compare_digest(mac.encode(), self.form_mac(stamp, client).encode()) and 0 <= age <= FORM_TOKEN_LIFE


class Ctx:
    def __init__(self, app, query, client_ip):
        self.app = app
        self.node = app.node
        self.db = app.db()
        self.query = query
        self.client_ip = client_ip
        self.now = time.time()
        self.unit = app.cfg.unit

    def url(self, path):
        return self.app.cfg.base_path + path

    def asset(self, name):
        return self.app.cfg.base_path + self.app.assets.path(name)

    def int_query(self, name):
        value = self.query.get(name, "")
        return int(value) if value.isdigit() and len(value) < 12 else None

    def pair_query(self, name):
        a, _, b = self.query.get(name, "").partition("-")
        if a.isdigit() and b.isdigit() and len(a) < 12 and len(b) < 12:
            return int(a), int(b)
        return None


def faucet_page(ctx, error=None, value="", sent=None):
    app = ctx.app
    cfg = app.cfg
    status = app.faucet.status()
    balance = status["balance"]
    message = None
    if sent:
        message = H.div(H.strong("Sent."), " ", f"{ui.amount_text(app.faucet.amount_sat)} {cfg.unit} is on its way: ",
                        H.a(ui.middle(sent), href=ctx.url(f"/tx/{sent}"), title=sent), cls="form-message is-ok", role="status")
    elif error:
        message = H.div(error, cls="form-message is-err", role="alert")
    empty = balance is not None and balance < cfg.faucet_amount
    out = status["left_today_sat"] < app.faucet.amount_sat
    form = H.form(
        H.label("Address", for_="address"),
        H.input(type="text", name="address", id="address", value=value, required=True, maxlength="120", autocomplete="off",
                autocapitalize="none", spellcheck="false", placeholder="tdash1x… or a legacy address", cls="mono"),
        H.input(type="hidden", name="token", value=app.form_token(client_key(ctx.client_ip))),
        H.div(message, cls="form-message-slot"),
        H.button(f"Send {ui.amount_text(app.faucet.amount_sat)} {cfg.unit}", type="submit", cls="button primary", disabled=empty or out),
        H.p("The faucet is empty right now." if empty else "The faucet has reached its limit for the last 24 hours." if out else None,
            cls="muted small"),
        method="post", action=ctx.url("/faucet"), cls="faucet-form")
    facts = ui.kv([
        ("Each request", ui.amount(ctx, app.faucet.amount_sat)),
        ("Faucet balance", ui.amount(ctx, int(balance * 100_000_000)) if balance is not None else H.span("the wallet is not answering", cls="muted")),
        ("Left for the last 24 hours", ui.amount(ctx, status["left_today_sat"])),
        ("One address", f"once every {wait(cfg.faucet_address_cooldown)}"),
        ("One network address", f"once every {wait(cfg.faucet_ip_cooldown)}"),
        ("Paid from", "a post-quantum output when one is ready, otherwise ordinary coins") if status["pq_spend"] else None,
    ])
    body = [ui.title_row(None, "Faucet"),
            H.p("Devnet coins have no value. They exist to try this network out.", cls="lead"),
            H.div(ui.card("Get devnet coins", form), ui.card("Limits", facts), cls="faucet-grid")]
    return ui.page(ctx, "Faucet", body, active="/faucet")


def wait(seconds):
    if seconds % 3600 == 0 and seconds >= 3600:
        return f"{seconds // 3600} h" if seconds != 3600 else "hour"
    if seconds % 60 == 0 and seconds >= 60:
        return f"{seconds // 60} min" if seconds != 60 else "minute"
    return f"{seconds} s"


class Handler(BaseHTTPRequestHandler):
    server_version = "pqexplorer"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30  # a connection that sends nothing for this long is closed
    app = None

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)

    def client_ip(self):
        """The visitor's address: the socket's, or the one a known number of reverse proxies in front reported"""
        hops = self.app.cfg.proxy_hops
        if hops:
            # every X-Forwarded-For line counts: a proxy may add a line of its own below the visitor's
            lines = self.headers.get_all("X-Forwarded-For") or []
            forwarded = [part.strip() for part in ",".join(lines).split(",") if part.strip()]
            if len(forwarded) >= hops:
                return forwarded[-hops]
        return self.client_address[0]

    def send(self, status, body, content_type="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        for name, value in headers:
            self.send_header(name, value)
        if not any(name == "Cache-Control" for name, _ in headers):
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def redirect(self, location):
        self.send(303 if self.command == "POST" else 302, b"", headers=(("Location", location),))

    def route(self):
        """(path without the base path, query) or None if the request is outside the base path"""
        parts = urlsplit(self.path)
        path = parts.path
        base = self.app.cfg.base_path
        if base and (path == base or path.startswith(base + "/")):
            path = path[len(base):] or "/"
        query = {key: values[0] for key, values in parse_qs(parts.query, max_num_fields=8).items()}
        return path, query

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        try:
            self.get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("GET %s", self.path)
            self.send(500, "Something went wrong on the explorer's side.", "text/plain; charset=utf-8")

    def get(self):
        try:
            path, query = self.route()
        except ValueError:
            return self.send(400, "Bad request", "text/plain; charset=utf-8")
        app = self.app
        if path == "/health":
            return self.health()
        if path.startswith("/static/"):
            entry = app.assets.files.get(path[len("/static/"):])
            if entry is None:
                return self.send(404, "Not found", "text/plain; charset=utf-8")
            return self.send(200, entry[0], entry[1], headers=(("Cache-Control", "public, max-age=31536000, immutable"),))
        ctx = Ctx(app, query, self.client_ip())
        if path == "/faucet":
            if not app.cfg.faucet_enabled:
                return self.send(*pages.not_found(ctx, "No faucet here", "This explorer runs without a faucet."))
            sent = query.get("sent", "")
            return self.send(200, faucet_page(ctx, sent=sent if pages.HEX64.match(sent) else None))
        for pattern, view in ROUTES:
            match = pattern.match(path)
            if match:
                status, body = view(ctx, *match.groups())
                if status == 302:
                    return self.redirect(body)
                return self.send(status, body)
        self.send(*pages.not_found(ctx, "No such page"))

    def do_POST(self):
        try:
            self.post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("POST %s", self.path)
            self.send(500, "Something went wrong on the explorer's side.", "text/plain; charset=utf-8")

    def post(self):
        app = self.app
        path, query = self.route()
        if path != "/faucet" or not app.cfg.faucet_enabled:
            return self.send(404, "Not found", "text/plain; charset=utf-8")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.send(411, "Length required", "text/plain; charset=utf-8")
        if not 0 <= length <= MAX_FORM or "application/x-www-form-urlencoded" not in self.headers.get("Content-Type", ""):
            self.close_connection = True
            return self.send(413, "Request too large", "text/plain; charset=utf-8")
        form = {key: values[0] for key, values in parse_qs(self.rfile.read(length).decode("utf-8", "replace"), max_num_fields=4).items()}
        ctx = Ctx(app, query, self.client_ip())
        value = form.get("address", "")[:120]
        if (self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none")
                or not app.form_token_ok(form.get("token"), client_key(ctx.client_ip))):
            return self.send(400, faucet_page(ctx, error="The form had expired. Check the address and send it again.", value=value))
        try:
            _, txid = app.faucet.request(value, ctx.client_ip)
        except Refused as e:
            headers = (("Retry-After", str(int(e.retry_after))),) if e.retry_after else ()
            return self.send(429 if e.retry_after else 400, faucet_page(ctx, error=e.message, value=value), headers=headers)
        log.info("faucet: paid %s (%s)", ui.middle(txid), ctx.client_ip)
        self.redirect(ctx.url(f"/faucet?sent={quote(txid)}"))

    def health(self):
        state = self.app.indexer.state.get()
        node_height = (state["info"] or {}).get("blocks")
        body = {
            "status": "ok" if state["node_ok"] else "degraded",
            "version": __version__,
            "node_reachable": state["node_ok"],
            "node_height": node_height,
            "indexed_height": state["indexed_height"],
            "synced": state["node_ok"] and node_height is not None and state["indexed_height"] >= node_height,
        }
        if state["error"]:
            body["error"] = state["error"]
        self.send(200 if state["node_ok"] else 503, json.dumps(body), "application/json")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    app = None

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.app.release_db()


def make_server(app, host, port):
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = Server((host, port), handler)
    server.app = app
    return server
