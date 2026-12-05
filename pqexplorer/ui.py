"""Page frame and the components the pages share."""

import time
from datetime import datetime, timezone

from .html import H, Markup, tag

SPECIAL_TYPES = {
    1: ("ProRegTx", "Masternode registration"),
    2: ("ProUpServTx", "Masternode service update"),
    3: ("ProUpRegTx", "Masternode registrar update"),
    4: ("ProUpRevTx", "Masternode revocation"),
    5: ("CbTx", "Coinbase"),
    6: ("QcTx", "Quorum commitment"),
    7: ("MnHfTx", "Hard fork signal"),
    8: ("AssetLockTx", "Asset lock"),
    9: ("AssetUnlockTx", "Asset unlock"),
    10: ("ProDisTx", "Masternode dissolution"),
    11: ("ProUpShareTx", "Masternode share update"),
    12: ("ProUpSharedRegTx", "Shared masternode registrar update"),
    13: ("ProUpAttTx", "Attestation key update"),
    17: ("ProUpBls24Tx", "BLS24-509 operator key update"),
    19: ("ProUpPqTx", "Lattice key registration"),
}
PAYLOAD_KEYS = ("proRegTx", "proUpServTx", "proUpRegTx", "proUpRevTx", "cbTx", "qcTx", "mnhfTx", "assetLockTx",
                "assetUnlockTx", "proDisTx", "proUpShareTx", "proUpSharedRegTx", "proUpAttTx", "proUpBls24Tx", "proUpPqTx")
OUTPUT_KINDS = {
    "pqmerkleroot": "Post-quantum",
    "pubkeyhash": "P2PKH",
    "scripthash": "P2SH",
    "pubkey": "P2PK",
    "multisig": "Multisig",
    "nulldata": "Data",
    "nonstandard": "Non-standard",
}
SCHEMES = {"mldsa65": "ML-DSA-65", "xmss": "XMSS"}
KEY_TONES = {"SHRINCS": "hash", "SLH-DSA-SHA2-128s": "hash", "ML-DSA-44": "lattice", "secp256k1": "plain"}

ICON_COPY = Markup('<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><rect x="5" y="5" width="8.5" height="8.5" '
                   'rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M3 10.5V3.5A1 1 0 0 1 4 2.5h7" '
                   'fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>')
ICON_CHECK = Markup('<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 4.8" fill="none" '
                    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>')
ICON_SEARCH = Markup('<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="7" cy="7" r="4.5" fill="none" '
                     'stroke="currentColor" stroke-width="1.5"/><path d="M10.5 10.5L14 14" stroke="currentColor" stroke-width="1.5" '
                     'stroke-linecap="round"/></svg>')
ICON_THEME = Markup('<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="5.5" fill="none" '
                    'stroke="currentColor" stroke-width="1.5"/><path d="M8 2.5a5.5 5.5 0 0 1 0 11z" fill="currentColor"/></svg>')


# ---- formatting

def number(n):
    return f"{n:,}"


def amount_text(sat):
    whole, frac = divmod(abs(int(sat)), 100_000_000)
    digits = f"{frac:08d}".rstrip("0").ljust(2, "0")
    return f"{'-' if sat < 0 else ''}{whole:,}.{digits}"


def amount(ctx, sat, signed=False):
    if sat is None:
        return H.span("unknown", cls="muted")
    text = amount_text(sat)
    if signed and sat > 0:
        text = "+" + text
    return H.span(H.span(text, cls="num"), " ", H.span(ctx.unit, cls="unit"), cls="amount")


def size(n):
    if n is None:
        return H.span("not reported", cls="muted")
    if n < 1000:
        text = f"{n} B"
    elif n < 1_000_000:
        text = f"{n / 1000:.1f} kB"
    else:
        text = f"{n / 1_000_000:.2f} MB"
    return H.span(text, cls="num", title=f"{n:,} bytes")


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def age_text(seconds):
    if seconds < 45:
        return "just now"
    for unit, span in (("day", 86400), ("h", 3600), ("min", 60)):
        if seconds >= span:
            count = int(seconds // span)
            if unit == "day":
                return f"{count} day{'s' if count != 1 else ''} ago"
            return f"{count} {unit} ago"
    return "1 min ago"


def age(ts, now=None):
    now = time.time() if now is None else now
    return H.time(age_text(max(0, now - ts)), datetime=datetime.fromtimestamp(ts, timezone.utc).isoformat(), title=utc(ts))


def middle(text, head=8, tail=7):
    if len(text) <= head + tail + 1:
        return text
    return f"{text[:head]}…{text[-tail:]}"


def copy_button(value, label="Copy"):
    return H.button(H.span(ICON_COPY, cls="copy-idle"), H.span(ICON_CHECK, cls="copy-done"), cls="copy", type="button",
                    data_copy=value, title=label, aria_label=label)


def ident(value, href=None, head=8, tail=7, copy=True, full=False):
    """A hash or an address: shortened in the middle, the whole of it on hover and behind the copy button"""
    text = value if full else middle(value, head, tail)
    inner = H.a(text, href=href, title=value) if href else H.span(text, title=value)
    return H.span(inner, copy_button(value) if copy else None, cls="ident" + (" ident-full" if full else ""))


def chip(text, tone="plain", title=None):
    return H.span(text, cls=f"chip chip-{tone}", title=title)


def kv(rows):
    """A list of name and value pairs; a row that is None is left out"""
    return H.dl((H.div(H.dt(name), H.dd(value)) for name, value in (r for r in rows if r is not None)), cls="kv")


def card(title, *body, cls="", aside=None, id_=None):
    head = H.div(H.h2(title), aside, cls="card-head") if title else None
    return H.section(head, body, cls=("card " + cls).strip(), id=id_)


def table(columns, rows, cls="", empty="Nothing here yet.", tbody_id=None):
    """columns: (label, class) pairs; rows: lists of cells"""
    head = H.thead(H.tr(H.th(label, cls=c, scope="col") for label, c in columns))
    if not rows:
        return H.div(H.p(empty, cls="empty"), cls="table-wrap")
    body = H.tbody((H.tr(H.td(cell, cls=c) for cell, (_, c) in zip(row, columns)) for row in rows), id=tbody_id)
    return H.div(H.table(head, body, cls=("data " + cls).strip()), cls="table-wrap")


def more_link(href, tbody_id, label="Show older"):
    return H.p(H.a(label, href=href, cls="more", data_more=tbody_id), cls="more-row")


def stat(label, value, note=None, href=None):
    body = [H.div(label, cls="stat-label"), H.div(value, cls="stat-value"), H.div(note or Markup("&nbsp;"), cls="stat-note")]
    return H.a(body, href=href, cls="stat") if href else H.div(body, cls="stat")


def split_bar(parts):
    """A bar of labelled shares: (label, value, tone)"""
    total = sum(value for _, value, _ in parts) or 1
    rects, x = [], 0.0
    for label, value, tone in parts:
        width = 100 * value / total
        if value:
            rects.append(tag("rect", tag("title", f"{label}: {value:,} bytes"), x=f"{x:.2f}", y="0", width=f"{width:.2f}",
                             height="8", cls=f"bar-{tone}"))
        x += width
    return H.div(
        tag("svg", rects, cls="bar", viewBox="0 0 100 8", preserveAspectRatio="none", role="img",
            aria_label=", ".join(f"{label} {value:,} bytes" for label, value, _ in parts)),
        H.div((H.span(tag("svg", tag("rect", width="10", height="10", rx="2", cls=f"bar-{tone}"), cls="dot", viewBox="0 0 10 10"),
                      f"{label} ", H.span(f"{value:,} B", cls="num"), " ",
                      H.span(f"{100 * value / total:.0f}%", cls="muted"), cls="legend-item") for label, value, tone in parts),
              cls="legend"),
        cls="split")


def meter(done, total):
    width = 100 * done / total if total else 0
    return tag("svg", tag("rect", width="100", height="6", cls="meter-track"), tag("rect", width=f"{width:.1f}", height="6", cls="meter-fill"),
               cls="meter", viewBox="0 0 100 6", preserveAspectRatio="none", role="img", aria_label=f"{done} of {total}")


def note(text, tone="info"):
    return H.p(text, cls=f"note note-{tone}")


def tx_type_chip(tx_type):
    if tx_type == 0:
        return None
    short, long = SPECIAL_TYPES.get(tx_type, (f"type {tx_type}", f"Special transaction type {tx_type}"))
    tone = "pq" if tx_type in (13, 17, 19) else "plain"
    return chip(short, tone, title=f"{long} (type {tx_type})")


def output_kind_chip(kind):
    if kind is None:
        return None
    return chip(OUTPUT_KINDS.get(kind, kind), "pq" if kind == "pqmerkleroot" else "plain")


def lock_kind(scheme=None, proof_scheme=None):
    """How a ChainLock was made, from the fields the node gives"""
    if proof_scheme:
        return f"{SCHEMES.get(proof_scheme, proof_scheme)} certificate", "lattice"
    if scheme == 1:
        return "BLS24-509 quorum", "bls24"
    return "BLS12-381 quorum", "bls12"


# ---- frame

NAV = (("Blocks", "/blocks"), ("Mempool", "/mempool"), ("Masternodes", "/masternodes"), ("Network", "/network"), ("Faucet", "/faucet"))


def page(ctx, title, *body, active=None, wide=False):
    state = ctx.app.indexer.state.get()
    info = state["info"] or {}
    behind = state["node_ok"] and info and state["indexed_height"] < info.get("blocks", 0)
    banners = []
    if not state["node_ok"]:
        banners.append(H.div("The explorer cannot reach its node right now. Pages show what was indexed before.",
                             cls="banner banner-err", role="status"))
    elif behind:
        banners.append(H.div(f"Indexing the chain: block {number(max(0, state['indexed_height']))} of {number(info['blocks'])}.",
                             cls="banner", role="status"))
    nav = [H.a(label, href=ctx.url(path), cls="nav-link" + (" is-active" if active == path else ""),
               aria_current="page" if active == path else None)
           for label, path in NAV if path != "/faucet" or ctx.app.cfg.faucet_enabled]
    header = H.header(
        H.div(
            H.a(H.span("Dash", cls="brand-mark"), H.span(ctx.app.cfg.network_name, cls="brand-net"), href=ctx.url("/"), cls="brand"),
            H.form(H.label(ICON_SEARCH, cls="search-icon", for_="q"),
                   H.input(type="search", name="q", id="q", placeholder="Block, transaction, address or masternode",
                           autocomplete="off", spellcheck="false", aria_label="Search"),
                   action=ctx.url("/search"), method="get", cls="search", role="search"),
            H.button(ICON_THEME, type="button", cls="icon-button", id="theme-toggle", title="Switch between light and dark",
                     aria_label="Switch between light and dark"),
            cls="header-row"),
        H.nav(nav, cls="nav", aria_label="Sections"),
        cls="site-header")
    footer = H.footer(
        H.p("Experimental devnet. In planning; nothing here is scheduled on mainnet. Coins on this network have no value."),
        H.p(f"Indexed to block {number(max(0, state['indexed_height']))}", cls="muted"),
        cls="site-footer")
    document = H.html(
        H.head(
            H.meta(charset="utf-8"),
            H.meta(name="viewport", content="width=device-width, initial-scale=1"),
            H.meta(name="referrer", content="no-referrer"),
            H.title(f"{title} · {ctx.app.cfg.network_name} explorer"),
            H.link(rel="icon", href=ctx.asset("icon.svg"), type="image/svg+xml"),
            H.link(rel="stylesheet", href=ctx.asset("app.css")),
            H.script(src=ctx.asset("theme.js")),
        ),
        H.body(H.a("Skip to content", href="#main", cls="skip"), header, banners,
               H.main(body, id="main", cls="wide" if wide else None), footer,
               H.div(id="toast", cls="toast", role="status", aria_live="polite"),
               H.script(src=ctx.asset("app.js"), defer=True)),
        lang="en")
    return Markup("<!doctype html>") + document


def title_row(kicker, heading, *aside):
    return H.div(H.div(H.p(kicker, cls="kicker") if kicker else None, H.h1(heading)), H.div(aside, cls="title-aside") if aside else None,
                 cls="title-row")


def payload(value, depth=0, links=None, key=None):
    """A decoded payload as the node gives it: names and values, nested as they are.
    `links` maps the name of a field to a function that gives the address of a page for its value."""
    if isinstance(value, dict):
        return H.dl((H.div(H.dt(name), H.dd(payload(item, depth + 1, links, name))) for name, item in value.items()),
                    cls="kv payload" if depth == 0 else "kv payload nested")
    if isinstance(value, list):
        if not value:
            return H.span("none", cls="muted")
        if all(not isinstance(item, (dict, list)) for item in value):
            return H.div((H.div(payload(item, depth + 1, links)) for item in value), cls="stack")
        return H.div((H.div(payload(item, depth + 1, links), cls="payload-item") for item in value), cls="stack")
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return H.span("none", cls="muted")
    href = links[key](value) if links and key in links and isinstance(value, str) else None
    if href:
        return ident(value, href=href, head=16, tail=12)
    if isinstance(value, str) and len(value) > 40 and all(c in "0123456789abcdefABCDEF" for c in value):
        return H.span(ident(value, head=16, tail=12), " ", H.span(f"{len(value) // 2:,} bytes", cls="muted"), cls="hexval")
    return H.span(str(value), cls="num" if not isinstance(value, str) else "wrap")
