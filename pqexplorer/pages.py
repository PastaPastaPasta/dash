"""The pages. Each takes the request context and returns (status, html)."""

import re

from . import db as store
from . import pq, ui
from .html import H, Markup, join

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
PAGE = 25
LATTICE_ROLES = (("owner", "ownerKeyId", "ML-DSA-65"), ("voting", "votingKeyId", "ML-DSA-44"), ("operator", "operatorKeyId", "ML-DSA-65"))

FEATURES = (
    ("Post-quantum addresses",
     "Bech32m addresses that begin with tdash1x on a devnet pay to a new kind of output. Such an output commits to a "
     "tree of scripts whose keys are SHRINCS, SLH-DSA or ML-DSA-44, alone or together with a secp256k1 key."),
    ("Witness section",
     "A post-quantum output is spent through a witness that carries the signatures. A transaction page shows the "
     "size with and without the witness, and the key type of the script that signed."),
    ("Lattice masternode keys",
     "A masternode can register ML-DSA keys for its owner, voting and operator roles, and a withdrawal address "
     "for its collateral. The masternode pages list which keys each one has."),
    ("Quorums on BLS24-509",
     "Masternodes register a second operator key on the curve BLS24-509. When enough of them have one and quorums "
     "on that curve exist, the chain moves quorum signing to it."),
    ("ChainLock certificates",
     "A committee of masternodes signs blocks with ML-DSA-65 attestation keys, and their signatures form a "
     "certificate. Certificates first form beside quorum ChainLocks and, from a configured height, are the ChainLock."),
    ("Where to look",
     "Blocks and transactions are marked where they pay to or spend from a post-quantum address. The Network page "
     "shows finality, deployments and active quorums."),
)


def not_found(ctx, what, hint=None):
    body = ui.card(None, H.h1(what), H.p(hint or "Check the value and try again.", cls="muted"),
                   H.p(H.a("Back to the latest blocks", href=ctx.url("/"))), cls="narrow")
    return 404, ui.page(ctx, "Not found", body)


# ---- finality

def coinbase_lock_kind(scheme):
    return ui.lock_kind(scheme=scheme)


def finality(ctx, heights):
    """For each height: None if the node gave no best ChainLock, else a dict with `locked` and, if locked,
    how (`kind`, `tone`) and whether that lock is for this very block (`exact`)."""
    heights = list(heights)
    best = ctx.node.best_chainlock()
    if not heights or not best:
        return {h: None for h in heights}
    rows = ctx.db.execute(
        "SELECT height, cb_cl_scheme, cb_cl_diff FROM blocks WHERE height > ? AND height <= ? AND cb_cl_diff IS NOT NULL ORDER BY height",
        (min(heights), max(heights) + 64)).fetchall()
    embedded = [(r["height"] - 1 - r["cb_cl_diff"], r["cb_cl_scheme"]) for r in rows]
    best_kind = ui.lock_kind(best.get("scheme"), best.get("proof_scheme"))
    result = {}
    for h in heights:
        if h > best["height"]:
            result[h] = {"locked": False}
        elif h == best["height"]:
            result[h] = {"locked": True, "kind": best_kind[0], "tone": best_kind[1], "exact": True}
        else:
            found = next((e for e in embedded if e[0] >= h), None)
            kind = coinbase_lock_kind(found[1]) if found else best_kind
            result[h] = {"locked": True, "kind": kind[0], "tone": kind[1], "exact": bool(found) and found[0] == h}
    return result


def certificates_active(ctx, height):
    status = ctx.node.pqcl_status()
    if not status or not status.get("active"):
        return False
    activation = (status.get("stages") or {}).get("activationHeight")
    return activation is None or height >= activation


def without_attesters(ctx):
    """Certificates are active but no masternode has an attestation key, so none can form"""
    status = ctx.node.pqcl_status() or {}
    return bool(status.get("active")) and status.get("registeredKeys") == 0 and not status.get("bestCertificate")


def certificate(ctx, height, block_hash):
    if not certificates_active(ctx, height):
        return None
    cert = ctx.node.certificate(height)
    return cert if cert and cert.get("blockHash") == block_hash else None


def finality_chips(ctx, entry, cert=None):
    if entry is None:
        return H.span("unknown", cls="muted")
    if not entry["locked"]:
        chips = [ui.chip("Not locked yet", "wait")]
    else:
        chips = [ui.chip("ChainLocked", "ok"), ui.chip(entry["kind"], entry["tone"])]
    if cert and entry["locked"] and "certificate" in entry["kind"]:
        chips[-1] = cert_chip(ctx, cert)
    elif cert:
        chips.append(cert_chip(ctx, cert))
    return H.span(chips, cls="chips")


def committee(ctx):
    """Size and threshold of the committee that signs certificates, as `pqcl status` gives them"""
    return (ctx.node.pqcl_status() or {}).get("chainlocksQuorum") or {}


def signers_text(ctx, cert):
    needed = committee(ctx).get("threshold")
    return f"{cert['signerCount']} signers" + (f", {needed} needed" if needed else "")


def cert_chip(ctx, cert):
    scheme = ui.SCHEMES.get(cert["scheme"], cert["scheme"])
    return ui.chip(f"{scheme} certificate · {signers_text(ctx, cert)}", "lattice",
                   title=f"Certificate {cert['hash']}, {cert['size']:,} bytes")


# ---- home and block lists

def block_rows(ctx, rows, with_certs=True):
    marks = finality(ctx, [r["height"] for r in rows])
    out = []
    for r in rows:
        cert = certificate(ctx, r["height"], r["hash"]) if with_certs else None
        out.append([
            H.a(ui.number(r["height"]), href=ctx.url(f"/block/{r['height']}"), cls="num strong"),
            ui.ident(r["hash"], href=ctx.url(f"/block/{r['hash']}"), copy=False),
            ui.age(r["time"], ctx.now),
            join(H.span(ui.number(r["ntx"]), cls="num"),
                 ui.chip(f"{r['n_pq']} post-quantum", "pq") if r["n_pq"] else None),
            ui.size(r["size"]),
            finality_chips(ctx, marks[r["height"]], cert),
        ])
    return out


BLOCK_COLUMNS = (("Height", "c-height"), ("Hash", "c-hash hide-s"), ("Time", "c-time"), ("Transactions", "c-txs"),
                 ("Size", "c-size hide-s"), ("Finality", "c-final"))


def tx_summary_rows(ctx, rows):
    out = []
    for r in rows:
        chips = [ui.tx_type_chip(r["type"])]
        if r["pq_in"]:
            chips.append(ui.chip("post-quantum spend", "pq"))
        if r["pq_out"]:
            chips.append(ui.chip("post-quantum output", "pq"))
        out.append([
            ui.ident(r["txid"], href=ctx.url(f"/tx/{r['txid']}"), copy=False),
            H.a(ui.number(r["height"]), href=ctx.url(f"/block/{r['height']}"), cls="num"),
            H.span(chips, cls="chips"),
            ui.amount(ctx, r["out_sat"]),
            ui.size(r["size"]),
        ])
    return out


TX_COLUMNS = (("Transaction", "c-hash"), ("Block", "c-height hide-s"), ("Kind", "c-kind"), ("Output", "c-amount"), ("Size", "c-size hide-s"))


def home(ctx):
    state = ctx.app.indexer.state.get()
    info = state["info"] or {}
    tip = store.tip(ctx.db)
    tip_row = store.block_by_height(ctx.db, tip["height"]) if tip else None
    best = ctx.node.best_chainlock()
    counts = store.counts(ctx.db)
    mn_count = ctx.node.masternode_count()
    pq_status = ctx.node.pq_status()
    masternodes = ctx.node.masternodes()

    stats = [ui.stat("Height", H.span(ui.number(tip["height"]) if tip else "none", cls="num"),
                     join("last block ", ui.age(tip_row["time"], ctx.now)) if tip_row else None,
                     href=ctx.url(f"/block/{tip['height']}") if tip else None)]
    if best:
        kind = ui.lock_kind(best.get("scheme"), best.get("proof_scheme"))
        stats.append(ui.stat("Best ChainLock", H.span(ui.number(best["height"]), cls="num"), ui.chip(kind[0], kind[1]),
                             href=ctx.url(f"/block/{best['blockhash']}")))
    else:
        stats.append(ui.stat("Best ChainLock", H.span("none", cls="muted"), "the node reports no ChainLock"))
    if mn_count:
        notes = []
        if pq_status and pq_status.get("active"):
            notes.append(f"{pq_status['fullSet']} with lattice keys")
        bls24 = sum(1 for mn in masternodes if mn["state"].get("pubKeyOperatorBls24"))
        if bls24:
            notes.append(f"{bls24} on BLS24-509")
        stats.append(ui.stat("Masternodes", H.span(f"{mn_count['enabled']}", cls="num"), ", ".join(notes) or f"of {mn_count['total']} registered",
                             href=ctx.url("/masternodes")))
    stats.append(ui.stat("Post-quantum transactions", H.span(ui.number(counts["pq_txs"]), cls="num"), "in confirmed blocks",
                         href=ctx.url("/pq")))

    about = ui.card(
        "What am I looking at",
        H.p("An explorer for an experimental Dash devnet that runs the five features below. They are in planning, "
            "and nothing here is scheduled on mainnet.", cls="lead"),
        H.div((H.div(H.h3(name), H.p(text)) for name, text in FEATURES), cls="features"),
        cls="about")
    blocks = ui.card("Latest blocks", ui.table(BLOCK_COLUMNS, block_rows(ctx, store.blocks_before(ctx.db, None, 10)), cls="blocks"),
                     aside=H.a("All blocks", href=ctx.url("/blocks")))
    pq_rows = store.recent_pq_txs(ctx.db, 8)
    pq_card = ui.card("Latest post-quantum transactions",
                      ui.table(TX_COLUMNS, tx_summary_rows(ctx, pq_rows),
                               empty="No transaction has paid to or spent from a post-quantum address yet."),
                      aside=H.a("All", href=ctx.url("/pq")) if pq_rows else None)
    special = store.recent_special_txs(ctx.db, 6)
    special_card = ui.card("Latest masternode and special transactions",
                           ui.table(TX_COLUMNS, tx_summary_rows(ctx, special), empty="None yet.")) if special else None
    head = ui.title_row(f"{info.get('chain', '')} chain".strip() if info.get("chain") else None,
                        f"{ctx.app.cfg.network_name} explorer", ui.chip("Experimental devnet", "warn"))
    return 200, ui.page(ctx, "Overview", head, H.div(stats, cls="stats"), about, blocks, pq_card, special_card, active="/")


def blocks(ctx):
    before = ctx.int_query("before")
    rows = store.blocks_before(ctx.db, before, PAGE)
    older = None
    if rows and rows[-1]["height"] > 0:
        older = ui.more_link(ctx.url(f"/blocks?before={rows[-1]['height']}"), "blocks-body", "Older blocks")
    body = ui.card(None, ui.table(BLOCK_COLUMNS, block_rows(ctx, rows), cls="blocks", tbody_id="blocks-body"), older)
    return 200, ui.page(ctx, "Blocks", ui.title_row(None, "Blocks"), body, active="/blocks")


def pq_transactions(ctx):
    before = ctx.pair_query("before")
    rows = store.recent_pq_txs(ctx.db, PAGE, before)
    older = None
    if len(rows) == PAGE:
        older = ui.more_link(ctx.url(f"/pq?before={rows[-1]['height']}-{rows[-1]['idx']}"), "pq-body", "Older transactions")
    body = ui.card(None, ui.table(TX_COLUMNS, tx_summary_rows(ctx, rows), tbody_id="pq-body",
                                  empty="No transaction has paid to or spent from a post-quantum address yet."), older)
    head = ui.title_row(None, "Post-quantum transactions")
    intro = H.p("Confirmed transactions with an output to a post-quantum address or an input that spends one.", cls="lead")
    return 200, ui.page(ctx, "Post-quantum transactions", head, intro, body)


# ---- block

def block(ctx, ref):
    if ref.isdigit() and len(ref) < 10:
        row = store.block_by_height(ctx.db, int(ref))
    elif HEX64.match(ref):
        row = store.block_by_hash(ctx.db, ref.lower())
    else:
        row = None
    if row is None:
        return not_found(ctx, "No such block in the index",
                         "The explorer knows blocks on the node's main chain, by height or by hash.")
    height = row["height"]
    live = ctx.node.block(row["hash"]) or {}
    mark = finality(ctx, [height])[height]
    cert = certificate(ctx, height, row["hash"])
    tip = store.tip(ctx.db)

    nav = [H.a("Previous", href=ctx.url(f"/block/{height - 1}"), cls="button") if height > 0 else H.span("Previous", cls="button is-off"),
           H.a("Next", href=ctx.url(f"/block/{height + 1}"), cls="button") if tip and height < tip["height"] else H.span("Next", cls="button is-off")]
    head = ui.title_row("Block", ui.number(height), H.span(nav, cls="pager"))

    sizes = None
    if row["strippedsize"] is not None and row["strippedsize"] != row["size"]:
        sizes = ui.split_bar([("Without witnesses", row["strippedsize"], "base"), ("Witnesses", row["size"] - row["strippedsize"], "witness")])
    summary = ui.card(None, ui.kv([
        ("Hash", ui.ident(row["hash"], full=True)),
        ("Finality", finality_chips(ctx, mark, cert) if live.get("chainlock") is not False or mark is None
            else H.span(ui.chip("Not locked yet", "wait"), cls="chips")),
        ("Time", join(ui.utc(row["time"]), " ", H.span("(", ui.age(row["time"], ctx.now), ")", cls="muted"))),
        ("Confirmations", H.span(ui.number(live["confirmations"]), cls="num")) if "confirmations" in live else None,
        ("Transactions", H.span(ui.number(row["ntx"]), cls="num")),
        ("Output total", ui.amount(ctx, row["out_sat"])),
        ("Size", join(ui.size(row["size"]), sizes)),
        ("Weight", H.span(ui.number(row["weight"]), cls="num")) if row["weight"] is not None else None,
        ("Merkle root", ui.ident(live["merkleroot"], head=16, tail=12)) if live.get("merkleroot") else None,
        ("Version", H.span(live["versionHex"], cls="mono")) if live.get("versionHex") else None,
        ("Difficulty", H.span(f"{live['difficulty']:.6g}", cls="num")) if live.get("difficulty") is not None else None,
    ]))

    cards = [summary]
    lock_rows = []
    if mark and mark["locked"]:
        lock_rows.append(("ChainLock", join(ui.chip(mark["kind"], mark["tone"]), " ",
                                            H.span("for this block" if mark["exact"] else "through the ChainLock of a later block", cls="muted"))))
    elif mark:
        lock_rows.append(("ChainLock", H.span("The node's best ChainLock is below this block.", cls="muted")))
    if cert:
        lock_rows += [
            ("Certificate", join(ui.chip(ui.SCHEMES.get(cert["scheme"], cert["scheme"]), "lattice"), " ",
                                 H.span(signers_text(ctx, cert), cls="num"),
                                 H.span(f" of {committee(ctx)['size']} members", cls="muted") if committee(ctx).get("size") else None)),
            ("Signer bitmap", H.span(cert["signers"], cls="mono")),
            ("Certificate hash", ui.ident(cert["hash"], head=16, tail=12)),
            ("Certificate size", ui.size(cert["size"])),
        ]
    elif certificates_active(ctx, height):
        lock_rows.append(("Certificate", H.span("None: no masternode has registered an attestation key." if without_attesters(ctx)
                                                else "The node holds no certificate for this block.", cls="muted")))
    if lock_rows:
        cards.append(ui.card("Finality", ui.kv(lock_rows)))

    cb = live.get("cbTx")
    if cb:
        rows = [("Payload version", H.span(cb["version"], cls="num"))]
        if "extensions" in cb:
            rows.append(("Extensions", H.span(cb["extensions"], cls="num")))
        if row["cb_cl_diff"] is not None:
            locked_height = height - 1 - cb["bestCLHeightDiff"]
            kind = coinbase_lock_kind(cb.get("bestCLScheme"))
            rows.append(("Best ChainLock in coinbase", join(
                H.a(f"block {ui.number(locked_height)}", href=ctx.url(f"/block/{locked_height}")), " ", ui.chip(kind[0], kind[1]),
                " ", H.span(f"height difference {cb['bestCLHeightDiff']}", cls="muted"))))
        elif "bestCLHeightDiff" in cb:
            rows.append(("Best ChainLock in coinbase", H.span("none: the payload carries no signature", cls="muted")))
        if "bls24SwitchHeight" in cb:
            rows.append(("BLS24-509 switch height", H.span(ui.number(cb["bls24SwitchHeight"]), cls="num") if cb["bls24SwitchHeight"]
                         else H.span("not decided", cls="muted")))
        shown = {"version", "extensions", "bestCLHeightDiff", "bls24SwitchHeight", "height"}
        rest = {k: v for k, v in cb.items() if k not in shown}
        cards.append(ui.card("Coinbase payload", ui.kv(rows),
                             H.details(H.summary("All payload fields"), ui.payload(rest)) if rest else None))

    offset = max(0, ctx.int_query("from") or 0)
    txs = store.block_txs(ctx.db, height, offset, 50)
    tx_rows = []
    for r in txs:
        chips = [ui.tx_type_chip(r["type"])]
        if r["pq_in"]:
            chips.append(ui.chip("post-quantum spend", "pq"))
        if r["pq_out"]:
            chips.append(ui.chip("post-quantum output", "pq"))
        tx_rows.append([
            H.span(r["idx"], cls="num muted"),
            ui.ident(r["txid"], href=ctx.url(f"/tx/{r['txid']}"), copy=False),
            H.span(chips, cls="chips"),
            ui.amount(ctx, r["out_sat"]),
            ui.size(r["size"]),
        ])
    more = None
    if offset + len(txs) < row["ntx"]:
        more = ui.more_link(ctx.url(f"/block/{height}?from={offset + 50}"), "block-txs", "More transactions")
    cards.append(ui.card(f"Transactions ({ui.number(row['ntx'])})",
                         ui.table((("#", "c-n"), ("Transaction", "c-hash"), ("Kind", "c-kind"), ("Output", "c-amount"), ("Size", "c-size hide-s")),
                                  tx_rows, tbody_id="block-txs"), more))
    return 200, ui.page(ctx, f"Block {height}", head, cards, active="/blocks")


# ---- transaction

def resolve_output(ctx, txid, n):
    row = store.output(ctx.db, txid, n)
    if row is not None:
        return {"value_sat": row["value_sat"], "address": row["address"], "type": row["type"]}
    return ctx.app.indexer.mempool.output(txid, n)


def address_link(ctx, address, head=10, tail=8):
    if not address:
        return H.span("no address", cls="muted")
    return ui.ident(address, href=ctx.url(f"/address/{address}"), head=head, tail=tail)


def witness_view(ctx, items, post_quantum):
    """What the witness of one input holds"""
    total = pq.witness_size(items)
    parts = pq.split_witness(items) if post_quantum else None
    listing = H.details(
        H.summary(f"Witness items ({len(items)})"),
        H.ol((H.li(H.span(f"{len(item) // 2:,} B", cls="num"), " ", ui.ident(item, head=16, tail=12) if len(item) > 40 else H.span(item, cls="mono"))
              for item in items), cls="items"))
    if not parts:
        return H.div(ui.kv([("Witness", join(ui.size(total), " in ", f"{len(items)} items"))]), listing, cls="witness")
    decoded = ctx.node.script(parts["leaf"])
    keys = pq.leaf_keys(decoded["asm"]) if decoded else []
    label = pq.describe_keys(keys)
    signatures = [len(item) // 2 for item in parts["inputs"]]
    # A script takes its inputs from the top of the stack: the last item goes to the first key
    paired = list(zip(keys, reversed(signatures))) if len(keys) == len(signatures) else None
    if paired:
        sig_cell = H.span((H.span(ui.chip(key, ui.KEY_TONES.get(key, "plain")), " ", H.span(f"{n:,} B", cls="num"), cls="pair")
                           for key, n in paired), cls="chips")
    else:
        sig_cell = H.span(", ".join(f"{n:,} B" for n in signatures), cls="num")
    rows = [
        ("Signed by", ui.chip(label, "pq") if label else H.span("The leaf script holds no key of a known type.", cls="muted")),
        ("Signatures", sig_cell),
        ("Leaf script", ui.size(len(parts["leaf"]) // 2)),
        ("Control block", join(ui.size(len(parts["control"]) // 2), " ",
                               H.span(f"script tree depth {parts['depth']}, leaf version 0x{parts['leaf_version']:02x}", cls="muted"))),
        ("Witness total", ui.size(total)),
    ]
    return H.div(ui.kv(rows), listing, cls="witness")


def transaction(ctx, txid):
    if not HEX64.match(txid):
        return not_found(ctx, "Not a transaction id", "A transaction id is 64 hexadecimal characters.")
    txid = txid.lower()
    row = store.tx(ctx.db, txid)
    block_row = store.block_by_height(ctx.db, row["height"]) if row else None
    tx = ctx.node.transaction(txid, block_row["hash"]) if block_row else ctx.node.transaction(txid)
    if tx is None and row is None:
        return not_found(ctx, "No such transaction",
                         "It is neither in a block of the node's main chain nor in its mempool.")
    if tx is None:
        return 503, ui.page(ctx, "Transaction", ui.card(None, H.h1("The node is not answering"),
                            H.p("The transaction is in the index, but its details come from the node. Try again shortly.", cls="muted"), cls="narrow"))

    coinbase = bool(tx["vin"]) and "coinbase" in tx["vin"][0]
    inputs, in_total, pq_spends = [], 0, 0
    for n, vin in enumerate(tx["vin"]):
        if "coinbase" in vin:
            inputs.append(H.li(H.div(H.span("Coinbase", cls="strong"), H.span("new coins and fees", cls="muted"), cls="io-line"), cls="io"))
            continue
        prev = resolve_output(ctx, vin["txid"], vin["vout"])
        witness = vin.get("txinwitness")
        post_quantum = bool(prev) and prev["type"] == "pqmerkleroot"
        if prev:
            in_total += prev["value_sat"]
        pq_spends += post_quantum
        inputs.append(H.li(
            H.div(address_link(ctx, prev["address"]) if prev else H.span("unknown output", cls="muted"),
                  ui.amount(ctx, prev["value_sat"]) if prev else None, cls="io-line"),
            H.div(ui.output_kind_chip(prev["type"]) if prev else None,
                  H.span("from ", H.a(f"{ui.middle(vin['txid'])}:{vin['vout']}", href=ctx.url(f"/tx/{vin['txid']}"), title=vin["txid"]), cls="muted"),
                  cls="io-meta"),
            witness_view(ctx, witness, post_quantum) if witness else None,
            cls="io" + (" io-pq" if post_quantum else "")))
    outputs, out_total, pq_outs = [], 0, 0
    spent = {r["n"]: r for r in store.tx_outputs(ctx.db, txid)} if row else {}
    for out in tx["vout"]:
        script = out["scriptPubKey"]
        out_total += out["valueSat"]
        pq_outs += script.get("type") == "pqmerkleroot"
        known = spent.get(out["n"])
        if known is not None and known["spent_txid"]:
            status = H.span("spent in ", H.a(ui.middle(known["spent_txid"]), href=ctx.url(f"/tx/{known['spent_txid']}"), title=known["spent_txid"]), cls="muted")
        elif known is not None and script.get("type") != "nulldata":
            status = H.span("unspent", cls="muted")
        else:
            status = None
        outputs.append(H.li(
            H.div(address_link(ctx, script.get("address")) if script.get("address") else H.span(ui.OUTPUT_KINDS.get(script.get("type"), script.get("type")), cls="muted"),
                  ui.amount(ctx, out["valueSat"]), cls="io-line"),
            H.div(ui.output_kind_chip(script.get("type")), status, cls="io-meta"),
            cls="io" + (" io-pq" if script.get("type") == "pqmerkleroot" else "")))

    chips = []
    if row:
        chips.append(ui.chip("Confirmed", "ok"))
    else:
        chips.append(ui.chip("In the mempool", "wait"))
    if tx.get("chainlock"):
        chips.append(ui.chip("ChainLocked", "ok"))
    if tx.get("instantlock_internal"):
        chips.append(ui.chip("InstantSend lock", "ok"))
    head = ui.title_row(ui.SPECIAL_TYPES[tx["type"]][1] if tx["type"] in ui.SPECIAL_TYPES and tx["type"] else "Transaction",
                        ui.ident(txid, full=True), H.span(chips, cls="chips"))

    base = pq.base_size(tx["size"], tx.get("weight"))
    size_cell = [ui.size(tx["size"])]
    if base is not None and base != tx["size"]:
        size_cell.append(ui.split_bar([("Without witness", base, "base"), ("Witness", tx["size"] - base, "witness")]))
    fee = row["fee_sat"] if row else (in_total - out_total if not coinbase and tx["vin"] and all(
        resolve_output(ctx, v["txid"], v["vout"]) for v in tx["vin"]) else None)
    summary_rows = [
        ("Block", join(H.a(ui.number(row["height"]), href=ctx.url(f"/block/{row['height']}"), cls="num"), " ",
                       H.span(f"{ui.number(tx['confirmations'])} confirmations", cls="muted") if "confirmations" in tx else None)) if row
        else ("Block", H.span("not in a block yet", cls="muted")),
        ("Time", join(ui.utc(tx["time"]), " ", H.span("(", ui.age(tx["time"], ctx.now), ")", cls="muted"))) if tx.get("time") else None,
        ("InstantSend", H.span("locked" if tx.get("instantlock_internal") else "the node holds no InstantSend lock for it",
                               cls=None if tx.get("instantlock_internal") else "muted")) if "instantlock_internal" in tx else None,
        ("Size", size_cell),
        ("Virtual size", join(H.span(ui.number(tx["vsize"]), cls="num"), " ", H.span("vB", cls="unit"))) if "vsize" in tx else None,
        ("Weight", H.span(ui.number(tx["weight"]), cls="num")) if "weight" in tx else None,
        ("Fee", join(ui.amount(ctx, fee), H.span(f" {fee / tx['vsize']:.2f} duffs per vB", cls="muted") if fee and tx.get("vsize") else None))
        if fee is not None and not coinbase and tx["vin"] else None,
        ("Version", join(H.span(tx["version"], cls="num"), H.span(f" type {tx['type']}", cls="muted") if tx["type"] else None)),
        ("Lock time", H.span(ui.number(tx["locktime"]), cls="num")) if tx.get("locktime") else None,
    ]
    cards = [ui.card(None, ui.kv(summary_rows))]
    if pq_spends or pq_outs:
        facts = []
        if pq_spends:
            facts.append(f"{pq_spends} post-quantum input{'s' if pq_spends != 1 else ''}"
                         + (f", {tx['size'] - base:,} bytes of witness" if base is not None else ""))
        if pq_outs:
            facts.append(f"{pq_outs} output{'s' if pq_outs != 1 else ''} to a post-quantum address")
        cards.append(H.p(ui.chip("Post-quantum", "pq"), " ", "; ".join(facts) + ".", cls="callout"))
    cards.append(H.div(
        ui.card(f"Inputs ({len(tx['vin'])})", H.ol(inputs, cls="io-list") if inputs else H.p("This transaction has no inputs.", cls="empty"),
                aside=ui.amount(ctx, in_total) if inputs and not coinbase else None),
        ui.card(f"Outputs ({len(tx['vout'])})", H.ol(outputs, cls="io-list") if outputs else H.p("This transaction has no outputs.", cls="empty"),
                aside=ui.amount(ctx, out_total) if outputs else None),
        cls="io-grid"))
    payload_key = next((key for key in ui.PAYLOAD_KEYS if key in tx), None)
    if tx["type"]:
        short, long = ui.SPECIAL_TYPES.get(tx["type"], (f"type {tx['type']}", "Special transaction"))
        links = {"proTxHash": lambda value: ctx.url(f"/masternode/{value}"),
                 "withdrawalAddress": lambda value: ctx.url(f"/address/{value}"),
                 "collateralHash": lambda value: ctx.url(f"/tx/{value}") if set(value) != {"0"} else None}
        body = ui.payload(tx[payload_key], links=links) if payload_key else H.p(
            "The node did not decode this payload.", H.span(f" {tx.get('extraPayloadSize', 0):,} bytes", cls="num"), cls="muted")
        cards.append(ui.card(f"{long} payload", body,
                             aside=H.span(ui.chip(short, "pq" if tx["type"] in (13, 17, 19) else "plain"), " ",
                                          H.span(f"type {tx['type']}, {tx.get('extraPayloadSize', 0):,} bytes", cls="muted"))))
    return 200, ui.page(ctx, f"Transaction {ui.middle(txid)}", head, cards)


# ---- address

def address(ctx, value):
    if len(value) > 120 or not value.isalnum():
        return not_found(ctx, "Not an address", "An address is made of letters and digits only.")
    info = ctx.node.address(value)
    if info is not None and not info.get("isvalid"):
        return not_found(ctx, "Not an address of this network", info.get("error") or "The node does not read it as an address.")
    canonical = info["address"] if info else value
    summary = store.address_summary(ctx.db, canonical)
    if info is None and not summary["txs"]:
        return not_found(ctx, "Unknown address", "The node is not answering and the index has nothing under this address.")
    if info and info.get("isplatform"):
        return not_found(ctx, "A Platform address", "This explorer follows the core chain; a Platform address holds nothing on it.")

    chips = []
    if info and info.get("ispostquantum"):
        chips.append(ui.chip("Post-quantum address", "pq"))
        if "witness_version" in info:
            chips.append(ui.chip(f"Bech32m, version {info['witness_version']}", "plain"))
    elif info:
        chips.append(ui.chip("Script hash address" if info.get("isscript") else "Key hash address", "plain"))
    head = ui.title_row("Address", ui.ident(canonical, full=True), H.span(chips, cls="chips"))

    pending = ctx.app.indexer.mempool.for_address(canonical)
    pending_delta = sum(p["received_sat"] - p["sent_sat"] for p in pending)
    stats = H.div(
        ui.stat("Balance", ui.amount(ctx, summary["balance"]),
                join(ui.amount(ctx, pending_delta, signed=True), " unconfirmed") if pending else f"{ui.number(summary['utxos'])} unspent outputs"),
        ui.stat("Received", ui.amount(ctx, summary["received"])),
        ui.stat("Sent", ui.amount(ctx, summary["sent"])),
        ui.stat("Transactions", H.span(ui.number(summary["txs"]), cls="num"), f"{len(pending)} in the mempool" if pending else None),
        cls="stats")
    cards = [stats]
    if info and info.get("ispostquantum"):
        cards.append(ui.card("Output script", ui.kv([
            ("Merkle root", ui.ident(info["merkle_root"], head=16, tail=12)) if info.get("merkle_root") else None,
            ("Script", H.span(info["scriptPubKey"], cls="mono wrap")),
        ])))
    if pending:
        cards.append(ui.card("In the mempool", ui.table(
            (("Transaction", "c-hash"), ("Change", "c-amount")),
            [[ui.ident(p["txid"], href=ctx.url(f"/tx/{p['txid']}"), copy=False), ui.amount(ctx, p["received_sat"] - p["sent_sat"], signed=True)]
             for p in pending])))

    utxos = store.address_utxos(ctx.db, canonical, 50)
    if utxos:
        cards.append(ui.card(
            f"Unspent outputs ({ui.number(summary['utxos'])})",
            ui.table((("Output", "c-hash"), ("Block", "c-height"), ("Amount", "c-amount")),
                     [[H.span(ui.ident(u["txid"], href=ctx.url(f"/tx/{u['txid']}"), copy=False), H.span(f":{u['n']}", cls="muted")),
                       H.a(ui.number(u["height"]), href=ctx.url(f"/block/{u['height']}"), cls="num"), ui.amount(ctx, u["value_sat"])]
                      for u in utxos]),
            H.p(f"The newest 50 of {ui.number(summary['utxos'])}.", cls="muted small") if summary["utxos"] > 50 else None))

    before = ctx.pair_query("before")
    history = store.address_history(ctx.db, canonical, PAGE, before)
    more = None
    if len(history) == PAGE:
        more = ui.more_link(ctx.url(f"/address/{canonical}?before={history[-1]['height']}-{history[-1]['idx']}"), "history-body", "Older transactions")
    cards.append(ui.card(
        "History",
        ui.table((("Transaction", "c-hash"), ("Block", "c-height"), ("Change", "c-amount")),
                 [[ui.ident(h["txid"], href=ctx.url(f"/tx/{h['txid']}"), copy=False),
                   H.a(ui.number(h["height"]), href=ctx.url(f"/block/{h['height']}"), cls="num"),
                   ui.amount(ctx, h["received_sat"] - h["sent_sat"], signed=True)] for h in history],
                 tbody_id="history-body", empty="No confirmed transaction has used this address."),
        more))
    return 200, ui.page(ctx, f"Address {ui.middle(canonical, 10, 8)}", head, cards)


# ---- mempool

def mempool(ctx):
    txs, total = ctx.app.indexer.mempool.snapshot()
    rows = []
    for tx in txs:
        chips = [ui.tx_type_chip(tx["type"])]
        if any("txinwitness" in vin for vin in tx["vin"]):
            chips.append(ui.chip("witness", "pq"))
        if any(out["scriptPubKey"].get("type") == "pqmerkleroot" for out in tx["vout"]):
            chips.append(ui.chip("post-quantum output", "pq"))
        if tx.get("instantlock_internal"):
            chips.append(ui.chip("InstantSend lock", "ok"))
        rows.append([
            ui.ident(tx["txid"], href=ctx.url(f"/tx/{tx['txid']}"), copy=False),
            ui.age(tx["seen"], ctx.now),
            H.span(chips, cls="chips"),
            ui.amount(ctx, sum(out["valueSat"] for out in tx["vout"])),
            ui.size(tx["size"]),
        ])
    head = ui.title_row(None, "Mempool", H.span(f"{ui.number(total)} transaction{'s' if total != 1 else ''}", cls="muted"))
    body = ui.card(None, ui.table((("Transaction", "c-hash"), ("First seen", "c-time"), ("Kind", "c-kind"), ("Output", "c-amount"), ("Size", "c-size hide-s")),
                                  rows, empty="The node's mempool is empty."),
                   H.p(f"The newest {len(txs):,} of {total:,}.", cls="muted small") if total > len(txs) else None)
    return 200, ui.page(ctx, "Mempool", head, body, active="/mempool")


# ---- masternodes

def masternode_keys(state):
    """Chips for the keys a masternode has registered, from its state as `protx list` gives it"""
    chips = []
    if state.get("pubKeyOperator") and set(state["pubKeyOperator"]) != {"0"}:
        chips.append(ui.chip("BLS12-381", "bls12", title="Operator key on BLS12-381"))
    if state.get("pubKeyOperatorBls24"):
        chips.append(ui.chip("BLS24-509", "bls24", title="Operator key on BLS24-509"))
    lattice = state.get("pq") or {}
    roles = [role for role, key, _ in LATTICE_ROLES if lattice.get(key)]
    if roles:
        chips.append(ui.chip(f"Lattice: {', '.join(roles)}", "lattice", title="ML-DSA keys registered for these roles"))
    for key in state.get("attestationKeys") or []:
        chips.append(ui.chip(f"Attestation {ui.SCHEMES.get(key['scheme'], key['scheme'])}", "lattice", title="Attestation key for ChainLock certificates"))
    if lattice.get("withdrawalAddressSet"):
        chips.append(ui.chip("Withdrawal address", "plain"))
    return chips


def masternodes(ctx):
    listed = ctx.node.masternodes()
    count = ctx.node.masternode_count()
    status = ctx.node.pq_status()
    bls24 = sum(1 for mn in listed if mn["state"].get("pubKeyOperatorBls24"))
    attest = sum(1 for mn in listed if mn["state"].get("attestationKeys"))
    stats = [ui.stat("Registered", H.span(len(listed), cls="num"), f"{count['enabled']} enabled" if count else None)]
    if status and status.get("active"):
        stats.append(ui.stat("Lattice keys", H.span(status["fullSet"], cls="num"), f"owner, voting and operator; {status['withWithdrawalAddress']} with a withdrawal address"))
    stats.append(ui.stat("BLS24-509 operator key", H.span(bls24, cls="num")))
    stats.append(ui.stat("Attestation key", H.span(attest, cls="num")))
    rows = []
    for mn in sorted(listed, key=lambda m: m["state"].get("registeredHeight", 0)):
        state = mn["state"]
        banned = state.get("PoSeBanHeight", -1) != -1
        service = ((state.get("addresses") or {}).get("core_p2p") or [state.get("service", "")])[0]
        rows.append([
            ui.ident(mn["proTxHash"], href=ctx.url(f"/masternode/{mn['proTxHash']}"), copy=False),
            H.span(mn.get("type", ""), cls="muted"),
            ui.chip(f"PoSe banned at {state['PoSeBanHeight']}", "err") if banned else ui.chip("Valid", "ok"),
            H.span(service, cls="mono small"),
            H.span(masternode_keys(state), cls="chips"),
        ])
    head = ui.title_row(None, "Masternodes")
    body = ui.card(None, ui.table((("ProTx hash", "c-hash"), ("Type", "c-type hide-s"), ("Status", "c-status"), ("Service", "c-service hide-m"), ("Registered keys", "c-keys")),
                                  rows, empty="The node lists no masternode." if listed == [] else "Nothing here yet."))
    return 200, ui.page(ctx, "Masternodes", head, H.div(stats, cls="stats"), body, active="/masternodes")


def payout_rows(ctx, state):
    """One payout address, or (a newer form of the masternode's state) a list of them with their shares"""
    payouts = state.get("payouts")
    if payouts is None:
        return [("Payout address", address_link(ctx, state.get("payoutAddress"), 34, 0))]
    rows = []
    for payout in payouts:
        target = address_link(ctx, payout["address"], 34, 0) if payout.get("address") else H.span(payout.get("script", ""), cls="mono wrap")
        # the node gives the share in hundredths of a percent
        share = H.span(f" {payout['reward'] / 100:g}% of the owner's payout", cls="muted") if "reward" in payout else None
        rows.append(("Payout address", join(target, share)))
    return rows


def masternode(ctx, pro_tx_hash):
    if not HEX64.match(pro_tx_hash):
        return not_found(ctx, "Not a masternode", "A masternode is named by the 64 hexadecimal characters of its registration.")
    mn = ctx.node.masternode(pro_tx_hash.lower())
    if mn is None:
        return not_found(ctx, "No such masternode", "The node lists no masternode with this registration.")
    state = mn["state"]
    lattice = state.get("pq") or {}
    banned = state.get("PoSeBanHeight", -1) != -1
    head = ui.title_row(f"{mn.get('type', '')} masternode".strip(), ui.ident(mn["proTxHash"], full=True),
                        ui.chip(f"PoSe banned at {state['PoSeBanHeight']}", "err") if banned else ui.chip("Valid", "ok"))

    def key_value(value):
        return H.span(ui.ident(value, head=16, tail=12), " ", H.span(f"{len(value) // 2:,} bytes", cls="muted"), cls="hexval")

    operator = [("BLS12-381", join(ui.chip("BLS12-381", "bls12"), " ", key_value(state["pubKeyOperator"])))
                if state.get("pubKeyOperator") and set(state["pubKeyOperator"]) != {"0"} else ("BLS12-381", H.span("none", cls="muted")),
                ("BLS24-509", join(ui.chip("BLS24-509", "bls24"), " ", key_value(state["pubKeyOperatorBls24"])))
                if state.get("pubKeyOperatorBls24") else ("BLS24-509", H.span("not registered", cls="muted"))]
    cards = [ui.card("Operator keys", ui.kv(operator))]

    lattice_rows = []
    for role, key, algorithm in LATTICE_ROLES:
        if lattice.get(key):
            lattice_rows.append((f"{role.capitalize()} key", join(ui.chip(algorithm, "lattice"), " ", H.span("key id ", cls="muted"), ui.ident(lattice[key], head=16, tail=12))))
        else:
            lattice_rows.append((f"{role.capitalize()} key", H.span("not registered", cls="muted")))
    if "operatorKeyHeight" in lattice:
        lattice_rows.append(("Operator key since", H.a(f"block {ui.number(lattice['operatorKeyHeight'])}", href=ctx.url(f"/block/{lattice['operatorKeyHeight']}"))))
    if lattice.get("withdrawalAddressSet"):
        lattice_rows.append(("Withdrawal address", address_link(ctx, lattice["withdrawalAddress"], 34, 0) if lattice.get("withdrawalAddress")
                             else H.span(lattice.get("withdrawalScript", ""), cls="mono wrap")))
    else:
        lattice_rows.append(("Withdrawal address", H.span("not set", cls="muted")))
    cards.append(ui.card("Lattice keys", ui.kv(lattice_rows),
                         H.p("Each role has one ML-DSA parameter set; the node reports the key ids.", cls="muted small")))

    attestation = state.get("attestationKeys") or []
    if attestation:
        cards.append(ui.card("Attestation keys", (ui.kv([
            ("Scheme", ui.chip(ui.SCHEMES.get(key["scheme"], key["scheme"]), "lattice")),
            ("Key id", ui.ident(key["keyId"], head=16, tail=12)),
            ("Public key", key_value(key["pubKey"])) if key.get("pubKey") else None,
            ("Registered at", H.a(f"block {ui.number(key['registeredHeight'])}", href=ctx.url(f"/block/{key['registeredHeight']}"))) if "registeredHeight" in key else None,
            ("Start height", H.span(ui.number(key["startHeight"]), cls="num")) if "startHeight" in key else None,
        ]) for key in attestation)))
    else:
        cards.append(ui.card("Attestation keys", H.p("None registered.", cls="empty")))

    service = (state.get("addresses") or {}).get("core_p2p") or ([state["service"]] if state.get("service") else [])
    cards.append(ui.card("Registration", ui.kv([
        ("Registration transaction", ui.ident(mn["proTxHash"], href=ctx.url(f"/tx/{mn['proTxHash']}"))),
        ("Collateral", H.span(ui.ident(mn["collateralHash"], href=ctx.url(f"/tx/{mn['collateralHash']}")), H.span(f":{mn['collateralIndex']}", cls="muted"))),
        ("Collateral address", address_link(ctx, mn.get("collateralAddress"), 34, 0)) if mn.get("collateralAddress") else None,
        ("Service", H.span(", ".join(service), cls="mono")) if service else None,
        ("Registered at", H.a(f"block {ui.number(state['registeredHeight'])}", href=ctx.url(f"/block/{state['registeredHeight']}"))),
        ("Last paid at", H.a(f"block {ui.number(state['lastPaidHeight'])}", href=ctx.url(f"/block/{state['lastPaidHeight']}"))) if state.get("lastPaidHeight") else None,
        ("PoSe penalty", H.span(state.get("PoSePenalty", 0), cls="num")),
        ("Owner address", address_link(ctx, state.get("ownerAddress"), 34, 0)),
        ("Voting address", address_link(ctx, state.get("votingAddress"), 34, 0)),
        *payout_rows(ctx, state),
        ("Operator payout address", address_link(ctx, state["operatorPayoutAddress"], 34, 0)) if state.get("operatorPayoutAddress") else None,
        ("Operator reward", H.span(f"{mn['operatorReward']}%", cls="num")) if mn.get("operatorReward") else None,
    ])))
    return 200, ui.page(ctx, f"Masternode {ui.middle(mn['proTxHash'])}", head, cards, active="/masternodes")


# ---- network: finality, deployments, quorums

NEW_DEPLOYMENTS = (("pq", "Post-quantum outputs, witness section and Bech32m addresses"), ("pqmn", "Lattice masternode keys"),
                   ("bls24", "Quorums on BLS24-509"), ("pqcl", "ChainLock certificates"))


def deployment_status(entry):
    bip9 = entry.get("bip9") or {}
    if entry.get("active"):
        return ui.chip("Active", "ok")
    status = bip9.get("status")
    if status:
        return ui.chip(status.replace("_", " ").capitalize(), "wait")
    return ui.chip("Scheduled" if entry.get("height") is not None else "Not active", "wait")


def deployment_height(ctx, entry):
    """The height the node gives for a deployment; for one that is locked in, the earliest height it can be active at"""
    if entry.get("height") is not None:
        if entry.get("active"):
            return H.a(ui.number(entry["height"]), href=ctx.url(f"/block/{entry['height']}"), cls="num")
        return H.span(ui.number(entry["height"]), cls="num muted")
    bip9 = entry.get("bip9") or {}
    if bip9.get("status") == "locked_in" and bip9.get("min_activation_height"):
        return H.span(f"not before {ui.number(bip9['min_activation_height'])}", cls="num muted")
    return H.span("", cls="muted")


def quorum_curve(name, attestation_names, scheme):
    """The node does not state a quorum type's curve; its name does"""
    if name in attestation_names:
        return ui.chip(f"{ui.SCHEMES.get(scheme, scheme or 'attestation')} attestation", "lattice")
    if name.endswith("_bls24"):
        return ui.chip("BLS24-509", "bls24")
    return ui.chip("BLS12-381", "bls12")


def network(ctx):
    best = ctx.node.best_chainlock()
    deployment_info = ctx.node.deployments() or {}
    deployments = deployment_info.get("deployments") or {}
    status = ctx.node.pqcl_status()
    pqinfo = ctx.node.pqinfo()
    quorums = ctx.node.quorums()
    cards = []

    # finality
    rows = []
    if best:
        kind = ui.lock_kind(best.get("scheme"), best.get("proof_scheme"))
        signature = best.get("proof") if best.get("proof_scheme") else best.get("signature")
        rows += [
            ("Best ChainLock", join(H.a(f"block {ui.number(best['height'])}", href=ctx.url(f"/block/{best['blockhash']}")), " ", ui.chip(kind[0], kind[1]))),
            ("Certificate", ui.size(len(signature) // 2)) if signature and best.get("proof_scheme") else
            ("Signature", join(ui.size(len(signature) // 2), " ", ui.ident(signature, head=16, tail=12))) if signature else None,
            ("Certificate hash", ui.ident(best["proof_hash"], head=16, tail=12)) if best.get("proof_hash") else None,
        ]
    else:
        rows.append(("Best ChainLock", H.span("The node reports none.", cls="muted")))
    if status and status.get("bestCertificate"):
        cert = status["bestCertificate"]
        rows.append(("Best certificate", join(H.a(f"block {ui.number(cert['height'])}", href=ctx.url(f"/block/{cert['blockHash']}")), " ", cert_chip(ctx, cert))))
    recent = store.blocks_before(ctx.db, None, 12)
    marks = finality(ctx, [r["height"] for r in recent])
    recent_rows = []
    for r in recent:
        cert = certificate(ctx, r["height"], r["hash"])
        mark = marks[r["height"]]
        recent_rows.append([
            H.a(ui.number(r["height"]), href=ctx.url(f"/block/{r['height']}"), cls="num strong"),
            ui.chip("ChainLocked", "ok") if mark and mark["locked"] else ui.chip("Not locked yet", "wait") if mark else H.span("unknown", cls="muted"),
            ui.chip(mark["kind"], mark["tone"]) if mark and mark["locked"] else H.span("", cls="muted"),
            join(ui.chip(ui.SCHEMES.get(cert["scheme"], cert["scheme"]), "lattice"), " ", H.span(signers_text(ctx, cert), cls="num")) if cert
            else H.span("none" if certificates_active(ctx, r["height"]) else "", cls="muted"),
        ])
    cards.append(ui.card("Finality", ui.kv(rows),
                         ui.table((("Block", "c-height"), ("State", "c-status"), ("ChainLock by", "c-kind"), ("Certificate", "c-kind")), recent_rows),
                         id_="finality"))

    # deployments
    dep_rows = []
    for name, label in NEW_DEPLOYMENTS:
        entry = deployments.get(name)
        if entry is None:
            dep_rows.append([H.span(name, cls="mono strong"), label, ui.chip("Not scheduled", "plain"), H.span("", cls="muted")])
            continue
        dep_rows.append([H.span(name, cls="mono strong"), label, deployment_status(entry), deployment_height(ctx, entry)])
    dep_body = [ui.table((("Name", "c-name"), ("Feature", "c-feature hide-s"), ("Status", "c-status"), ("Height", "c-height")), dep_rows)]
    bls24 = deployments.get("bls24") or {}
    switch = bls24.get("bls24_switch")
    if bls24:
        switch_rows = [("Signing on BLS24-509", join("from ", H.a(f"block {ui.number(bls24['signing_height'])}", href=ctx.url(f"/block/{bls24['signing_height']}")))
                        if "signing_height" in bls24 else H.span("not decided yet", cls="muted"))]
        if switch:
            if "masternodes_registered" in switch:
                switch_rows.append(("Masternodes with a key", join(
                    H.span(f"{switch['masternodes_registered']} of {switch['masternodes_valid']}", cls="num"), " ",
                    ui.meter(switch["masternodes_registered"], switch["masternodes_valid"]), " ",
                    H.span(f"{switch['masternodes_required']} needed", cls="muted") if "masternodes_required" in switch else None)))
            for name, q in (switch.get("quorums") or {}).items():
                switch_rows.append((H.span(name, cls="mono"), join(H.span(f"{q['mined']} of {q['needed']} quorums mined", cls="num"), " ",
                                                                      ui.meter(min(q["mined"], q["needed"]), q["needed"]))))
            if "ready" in switch:
                switch_rows.append(("Conditions met", "yes" if switch["ready"] else "not yet"))
            if "next_decision_height" in switch:
                switch_rows.append(("Next decision at", H.span(ui.number(switch["next_decision_height"]), cls="num")))
        dep_body.append(H.h3("BLS24-509 switch"))
        dep_body.append(ui.kv(switch_rows))
    pqmn = deployments.get("pqmn") or {}
    extra = [(label, H.span(ui.number(pqmn[key]), cls="num")) for key, label in
             (("registration_height", "Lattice keys required for registrations from"), ("deadline_height", "Deadline for lattice keys"))
             if pqmn.get(key, -1) not in (-1, None)]
    if extra:
        dep_body.append(H.h3("Lattice keys"))
        dep_body.append(ui.kv(extra))
    others = [(name, entry) for name, entry in deployments.items() if name not in dict(NEW_DEPLOYMENTS)]
    if others:
        dep_body.append(H.details(H.summary(f"Other deployments ({len(others)})"), ui.table(
            (("Name", "c-name"), ("Status", "c-status"), ("Height", "c-height")),
            [[H.span(name, cls="mono"), deployment_status(entry), H.span(ui.number(entry["height"]) if entry.get("height") is not None else "", cls="num")]
             for name, entry in others])))
    cards.append(ui.card("Deployments", dep_body, id_="deployments"))

    # certificates
    if status:
        stages = status.get("stages") or {}
        committee = status.get("chainlocksQuorum") or {}
        tip_quorum = status.get("tipQuorum") or {}
        cert_rows = [
            ("Stage", ui.chip("Enforced: certificates are the ChainLock", "ok") if status.get("enforced")
             else ui.chip("Active, no certificates: no masternode has registered an attestation key", "plain") if without_attesters(ctx)
             else ui.chip("Shadow: certificates form beside quorum ChainLocks", "wait") if status.get("active") else ui.chip("Not active", "plain")),
            ("Scheme", ui.chip(ui.SCHEMES.get(status.get("scheme"), status.get("scheme")), "lattice")) if status.get("scheme") else None,
            ("Active from", H.span(ui.number(stages["activationHeight"]), cls="num")) if stages.get("activationHeight") is not None else None,
            ("Enforced from", H.span(ui.number(stages["enforcementHeight"]), cls="num")) if stages.get("enforcementHeight") is not None
            else ("Enforced from", H.span("not scheduled", cls="muted")) if status.get("active") else None,
            ("Committee", H.span(f"{committee['size']} members, {committee['threshold']} signatures needed, new every {committee['cycleLength']} blocks"))
            if committee else None,
            ("Registered attestation keys", H.span(status["registeredKeys"], cls="num")) if "registeredKeys" in status else None,
            ("Committee at the tip", join(H.span(f"{tip_quorum.get('members', 0)} members", cls="num"), " ",
                                          ui.chip("valid", "ok") if tip_quorum.get("valid") else ui.chip("not valid", "wait"))) if tip_quorum else None,
        ]
        body = [ui.kv(cert_rows)]
        participation = status.get("participation") or []
        if participation:
            body.append(H.h3("Participation by cycle"))
            body.append(ui.table((("Cycle from block", "c-height"), ("Attested", "c-kind")),
                                 [[H.span(ui.number(p["cycleHeight"]), cls="num"),
                                   join(H.span(f"{p['attested']} of {p['members']}", cls="num"), " ", ui.meter(p["attested"], p["members"]))]
                                  for p in reversed(participation)]))
        cards.append(ui.card("ChainLock certificates", body, id_="certificates"))

    # quorums
    if quorums is not None:
        attestation_names = {q["name"] for q in ((status or {}).get("chainlocksQuorum"), (status or {}).get("platformQuorum")) if q}
        sections = []
        for name, entries in quorums.items():
            if not entries:
                continue
            q_rows = []
            for entry in entries:
                for quorum_hash, q in entry.items():
                    q_rows.append([
                        ui.ident(quorum_hash, href=ctx.url(f"/block/{quorum_hash}"), copy=False),
                        H.a(ui.number(q["creationHeight"]), href=ctx.url(f"/block/{q['creationHeight']}"), cls="num"),
                        H.span(q.get("numValidMembers", ""), cls="num"),
                        H.span(q.get("healthRatio", ""), cls="num"),
                    ])
            sections.append(H.div(
                H.h3(H.span(name, cls="mono"), " ", quorum_curve(name, attestation_names, (status or {}).get("scheme")),
                     " ", H.span(f"{len(q_rows)} active", cls="muted")),
                ui.table((("Quorum hash", "c-hash"), ("Created at", "c-height"), ("Valid members", "c-n"), ("Health", "c-n hide-s")), q_rows),
                cls="quorum-type"))
        empty = [name for name, entries in quorums.items() if not entries]
        cards.append(ui.card("Active quorums", sections or H.p("The node lists no active quorum.", cls="empty"),
                             H.p("No active quorum of type: ", H.span(", ".join(empty), cls="mono"), ".", cls="muted small") if empty else None,
                             H.p("The curve is read from the name of the quorum type.", cls="muted small") if sections else None,
                             id_="quorums"))

    if pqinfo:
        retirement = deployment_info.get("pq_retirement") or {}
        flags = [("Post-quantum outputs", "active" if pqinfo.get("active") else "not active"),
                 ("ECDSA retired", "yes" if pqinfo.get("ecdsa_retired") else "no"),
                 ("Grace period after a retirement", H.span(f"{ui.number(retirement['grace'])} blocks", cls="num")) if "grace" in retirement else None,
                 ("Masternode payouts to post-quantum addresses", "yes" if pqinfo.get("masternode_payouts") else "no")]
        limits = pqinfo.get("limits") or {}
        if limits:
            flags.append(("Largest witness", join(ui.size(limits.get("max_witness_size")), " ",
                                                  H.span(f"standard up to {limits.get('max_standard_witness_size', 0):,} B", cls="muted"))))
        cards.append(ui.card("Post-quantum outputs", ui.kv(flags), id_="outputs"))
    head = ui.title_row(None, "Network")
    return 200, ui.page(ctx, "Network", head, cards, active="/network")


# ---- search

def search(ctx):
    q = (ctx.query.get("q") or "").strip()
    if not q:
        return 302, ctx.url("/")
    if q.isdigit() and len(q) < 10 and store.block_by_height(ctx.db, int(q)):
        return 302, ctx.url(f"/block/{int(q)}")
    if HEX64.match(q):
        q = q.lower()
        if store.block_by_hash(ctx.db, q):
            return 302, ctx.url(f"/block/{q}")
        # a masternode is named by the id of its registration, which is a transaction too: its page links to that
        if any(mn["proTxHash"] == q for mn in ctx.node.masternodes()):
            return 302, ctx.url(f"/masternode/{q}")
        if store.tx(ctx.db, q) or ctx.app.indexer.mempool.get(q):
            return 302, ctx.url(f"/tx/{q}")
        if ctx.node.transaction(q):
            return 302, ctx.url(f"/tx/{q}")
    elif q.isalnum() and len(q) <= 120:
        info = ctx.node.address(q)
        if info and info.get("isvalid") and not info.get("isplatform"):
            return 302, ctx.url(f"/address/{info['address']}")
        if info is None and store.address_summary(ctx.db, q)["txs"]:
            return 302, ctx.url(f"/address/{q}")
    body = ui.card(None, H.h1("Nothing found"),
                   H.p("Nothing on this network matches ", H.span(q[:80], cls="mono wrap"), "."),
                   H.p("Search takes a block height, a block hash, a transaction id, an address or a masternode's ProTx hash.", cls="muted"),
                   cls="narrow")
    return 404, ui.page(ctx, "Search", body)
