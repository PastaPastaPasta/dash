#!/usr/bin/env python3
"""A regtest network that produces every object the explorer shows, then stays up.

Runs inside the helper image (the devnet dashd image plus Python), on top of Dash Core's own
functional test framework from the same commit as the image. The order of stages is the
"513is" order of feature_pq_combined_orders.py: lattice masternode keys, BLS24-509 keys and
the switch (InstantSend moves with it), ML-DSA-65 attestation keys and certificates in the
shadow stage. Then post-quantum outputs of every key type are funded and spent, and the
network holds. A "continue" command takes it to enforced certificates, where it holds again.

Node 0 is the controller, the miner and the wallet, and is the node the explorer talks to.
While the network holds, commands are read from <control>/cmd/*.json (see e2e/ctl.py).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from decimal import Decimal
from pathlib import Path

from feature_pq_combined_orders import (
    CYCLE,
    DKG_INTERVAL,
    QUORUM_SIZE,
    SWITCH_DELAY,
    THRESHOLD,
    V24_HEIGHT,
    PqCombinedTest,
)
from test_framework.util import assert_equal, rpc_port

PQ_KINDS = ("shrincs", "slhdsa", "hybrid", "fallback", "mldsa")
START_BACK = 4 * 3600
ENFORCE_AFTER = 288

# The explorer's and the faucet's own lists of RPC methods: the node lets these users call nothing else
sys.path.insert(0, os.environ.get("PQX_REPO", "/repo"))
from pqexplorer.rpc import EXPLORER_METHODS, FAUCET_METHODS, FAUCET_PQ_METHODS, whitelist  # noqa: E402


def rpcauth(user, password):
    salt = secrets.token_hex(16)
    digest = hmac.new(salt.encode(), password.encode(), hashlib.sha256).hexdigest()
    return f"{user}:{salt}${digest}"


class PqxScenario(PqCombinedTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--control", dest="control", default="/data/control")
        parser.add_argument("--wallclock", dest="wallclock", action="store_true",
                            help="Start the nodes' clock near the present instead of at the genesis block's time")

    def set_test_params(self):
        # node 0: controller, miner, wallet. node 1: a plain full node. nodes 2 to 6: masternodes.
        self.set_dash_test_params(7, 5)

    def _initialize_mocktime(self, is_genesis):
        super()._initialize_mocktime(is_genesis)
        if self.options.wallclock:
            self.mocktime = int(time.time()) - START_BACK
            for node in self.nodes:
                node.mocktime = self.mocktime

    def setup_network(self):
        self.options.scheme = "mldsa65"
        self.options.order = "513is"
        self.control = Path(self.options.control)
        (self.control / "cmd").mkdir(parents=True, exist_ok=True)
        (self.control / "done").mkdir(parents=True, exist_ok=True)
        self.objects = {}
        self.pqmn_height, self.bls24_height, self.pqcl_height = 400, 22 * DKG_INTERVAL, 760
        self.enforce_height = self.pqcl_height + ENFORCE_AFTER
        common = [
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            f"-pqmnactivationheight={self.pqmn_height}",
            f"-bls24activationheight={self.bls24_height}",
            f"-bls24switchdelay={SWITCH_DELAY}",
            "-llmqplatformbls24=none",
            f"-pqclactivationheight={self.pqcl_height}",
            f"-pqclparams=mldsa65:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{self.enforce_height}",
            # Post-quantum outputs, the witness section and Bech32m addresses
            "-pqvbparams=pq:0:9999999999:0:10:8",
            "-txindex=1",
            "-debug=pqcl", "-debug=chainlocks",
        ]
        for args in self.extra_args:
            args.extend(common)

        allowed = {"explorer": whitelist(EXPLORER_METHODS),
                   "faucet": whitelist(sorted(set(FAUCET_METHODS) | set(FAUCET_PQ_METHODS)))}
        self.creds = {user: secrets.token_urlsafe(24) for user in allowed}
        exposed = ["-rpcbind=0.0.0.0", "-rpcallowip=0.0.0.0/0", "-rpcwhitelistdefault=0", "-rpcserialversion=1"]
        for user, methods in allowed.items():
            exposed.append(f"-rpcauth={rpcauth(user, self.creds[user])}")
            exposed.append(f"-rpcwhitelist={user}:{methods}")
        self.extra_args[0].extend(exposed)
        creds_file = self.control / "creds.json"
        creds_file.touch(mode=0o600)
        creds_file.write_text(json.dumps({"users": self.creds, "whitelist": allowed}))
        super(PqCombinedTest, self).setup_network()

    # ---- objects for the explorer

    def note(self, key, value):
        self.objects[key] = value
        self.log.info(f"object {key}: {value}")

    def wallet(self):
        return self.nodes[0].get_wallet_rpc(self.default_wallet_name)

    def pq_outputs(self):
        """An output of every post-quantum key type, and a spend of each"""
        node, wallet = self.nodes[0], self.wallet()
        assert node.getpqinfo()["active"], node.getpqinfo()
        addresses = {kind: wallet.pqgetnewaddress(kind, kind) for kind in PQ_KINDS}
        funding = {}
        for kind, address in addresses.items():
            txid = wallet.sendtoaddress(address, 10)
            decoded = wallet.gettransaction(txid, True, True)["decoded"]
            funding[kind] = (txid, next(o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address))
        self.mine_transactions()
        legacy = wallet.getnewaddress()
        onward = wallet.pqgetnewaddress("onward", "shrincs")
        spends = {}
        for kind, (txid, vout) in funding.items():
            # one output back to a legacy address, one on to a post-quantum address
            raw = node.createrawtransaction([{"txid": txid, "vout": vout}],
                                            {legacy: Decimal("4"), onward: Decimal("5.99")})
            signed = wallet.signrawtransactionwithwallet(raw)
            assert signed["complete"], signed
            spends[kind] = node.sendrawtransaction(signed["hex"])
        self.sync_mempools()
        mined = self.mine_transactions()
        in_block = node.getblock(mined)["tx"]
        for kind, txid in spends.items():
            assert txid in in_block, (kind, txid)
        self.note("pq", {"addresses": addresses, "funding": {k: v[0] for k, v in funding.items()},
                         "spends": spends, "spend_block": mined, "legacy": legacy, "onward": onward})

    def special_transactions(self):
        """One transaction of each special type the chain has, the newest of each"""
        node = self.nodes[0]
        found = {}
        for height in range(node.getblockcount(), 0, -1):
            for tx in node.getblock(node.getblockhash(height), 2)["tx"]:
                if tx["type"] not in (0, 5, 6):
                    found.setdefault(str(tx["type"]), tx["txid"])
        self.note("special", found)

    def faucet_wallets(self, load):
        """The faucet's wallets ("faucet" with ordinary coins, "faucetpq" with post-quantum outputs) are
        loaded on node 0 only while the network holds: the framework's own wallet calls name no wallet
        and fail with more than one loaded."""
        node = self.nodes[0]
        if not load:
            for name in ("faucet", "faucetpq"):
                if name in node.listwallets():
                    node.unloadwallet(name)
            return
        existing = {w["name"] for w in node.listwalletdir()["wallets"]}
        if "faucet" in existing:
            node.loadwallet("faucet")
            node.loadwallet("faucetpq")
            return
        wallet = self.wallet()
        node.createwallet(wallet_name="faucet", descriptors=True)
        node.createwallet(wallet_name="faucetpq", descriptors=True)
        address = node.get_wallet_rpc("faucet").getnewaddress()
        # ML-DSA-44: a key that signs without a state
        pq_address = node.get_wallet_rpc("faucetpq").pqgetnewaddress("", "mldsa")
        for _ in range(20):
            wallet.sendtoaddress(address, 25)
        for _ in range(2):
            wallet.sendtoaddress(pq_address, 5)
        self.sync_mempools()
        self.mine_transactions()
        self.note("faucet", {"address": address, "pq_address": pq_address})

    # ---- holding the network

    def state(self, stage):
        node = self.nodes[0]
        return {
            "stage": stage,
            "height": node.getblockcount(),
            "tip": node.getbestblockhash(),
            "mocktime": self.mocktime,
            "rpc_port": rpc_port(0),
            "heights": {"v24": V24_HEIGHT, "pqmn": self.pqmn_height, "bls24": self.bls24_height,
                        "pqcl": self.pqcl_height, "enforce": self.enforce_height},
            "masternodes": [mn.proTxHash for mn in self.mninfo],
            "objects": self.objects,
        }

    def write_state(self, stage):
        tmp = self.control / "state.json.tmp"
        tmp.write_text(json.dumps(self.state(stage), indent=1, default=str))
        os.replace(tmp, self.control / "state.json")

    def command(self, cmd):
        node, wallet = self.nodes[0], self.wallet()
        op = cmd["op"]
        if op == "mine":
            return self.mine(int(cmd.get("count", 1)))
        if op == "mine_tx":
            self.sync_mempools()
            self.bump_mocktime(10 * 60 + 1)
            return self.mine(1)
        if op == "chainlock":
            tip = self.mine(1)[0]
            self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
            return tip
        if op == "attest":
            tip = self.mine_until_attested()
            self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
            return tip
        if op == "send":
            return wallet.sendtoaddress(cmd["address"], cmd.get("amount", 1))
        if op == "islock":
            txid = cmd.get("txid") or wallet.sendtoaddress(cmd.get("address") or wallet.getnewaddress(), cmd.get("amount", 1))
            self.wait_for_instantlock(txid, timeout=120)
            return txid
        if op == "clock":
            while int(time.time()) > self.mocktime:
                # the scheduler is moved with the clock, an hour at most at a time
                self.bump_mocktime(min(3600, int(time.time()) - self.mocktime))
            return self.mocktime
        if op == "bump":
            self.bump_mocktime(int(cmd.get("seconds", 1)))
            return self.mocktime
        if op == "rpc":
            target = self.nodes[int(cmd.get("node", 0))]
            if cmd.get("wallet") is not None:
                target = target.get_wallet_rpc(cmd["wallet"])
            return getattr(target, cmd["method"])(*cmd.get("params", []))
        raise ValueError(f"unknown command {op}")

    def hold(self, stage):
        self.faucet_wallets(True)
        self.write_state(stage)
        self.log.info(f"Holding at stage {stage}, height {self.nodes[0].getblockcount()}")
        cmd_dir, done_dir = self.control / "cmd", self.control / "done"
        while True:
            pending = sorted(cmd_dir.glob("*.json"))
            if not pending:
                time.sleep(0.2)
                continue
            path = pending[0]
            cmd = json.loads(path.read_text())
            path.unlink()
            if cmd["op"] in ("continue", "stop"):
                self.faucet_wallets(False)
                (done_dir / path.name).write_text(json.dumps({"ok": True, "result": cmd["op"]}))
                return cmd["op"]
            try:
                answer = {"ok": True, "result": self.command(cmd)}
            except Exception as e:  # the network stays up whatever a command did
                self.log.exception("command failed")
                answer = {"ok": False, "error": repr(e)}
            self.write_state(stage)
            tmp = done_dir / (path.name + ".tmp")
            tmp.write_text(json.dumps(answer, default=str))
            os.replace(tmp, done_dir / path.name)

    # ---- the run

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        self.chainlocked_tip()
        self.activate_by_name("v24", expected_activation_height=V24_HEIGHT)
        self.mine_cycle_quorum()
        self.note("islock_bls12", self.islock_check("before any activation", "01"))
        self.stage_pqmn()
        self.mine_cycle_quorum()
        self.islock_check("with lattice keys", "01")
        self.stage_bls24(certificates_enforced=False)
        self.note("islock_after_switch", self.islock_check("after the switch", None))
        self.stage_pqcl(enforce=False)
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=112)
        self.note("islock_shadow", self.islock_check("certificates in the shadow stage", None))
        self.pq_outputs()
        self.one_chain()
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(tip)

        self.special_transactions()

        if self.hold("shadow") == "stop":
            return

        self.stage_pqcl_enforce_only()
        mn = self.mninfo[0]
        fee = self.fund(2)
        update = node.protx("update_service", mn.proTxHash, [f"127.0.0.1:{mn.nodePort}"],
                            self.bls24_keys[mn.proTxHash]["secret"], "", fee[1], True,
                            self.pq[mn.proTxHash]["operator"].seed)
        mined = self.mine_transactions()
        assert update in node.getblock(mined)["tx"]
        self.note("update_service", {"txid": update, "proTxHash": mn.proTxHash})
        self.one_chain()
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert_equal(node.getbestchainlock()["proof_scheme"], "mldsa65")

        self.hold("enforced")


if __name__ == '__main__':
    PqxScenario().main()
