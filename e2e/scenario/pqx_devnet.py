#!/usr/bin/env python3
"""A regtest network in the state of the experimental devnet, held at each step the explorer must show.

The devnet took the order of feature_pq_combined_orders.py "513is" with two differences: no
masternode registered an attestation key, so ChainLock certificates are active but none forms,
and certificates are never enforced (-pqclparams=…:-1:-1). Post-quantum outputs come later, by
-pqvbparams given to every node and a restart of each (stage D). Node 0 runs as the devnet's
wallet node does: -txindex=1 and nothing else for the explorer, in particular no
-rpcserialversion. Node 1 is a plain node without -txindex.

Holds, in order (ctl.py continue moves on):
  preswitch  lattice keys and BLS24-509 keys registered, certificates active, the switch not decided
  switched   ChainLocks and InstantSend on the quorums on BLS24-509, still no certificate
  outputs    stage D: post-quantum outputs active, an output of every key type funded and spent
"""

import json
import secrets
from pathlib import Path

from pqx_scenario import PqxScenario, rpcauth
from feature_pq_combined_orders import (
    CYCLE, DKG_INTERVAL, LLMQ_TEST_BLS24, QUORUM_SIZE, SCHEME_BLS12_381, SCHEME_BLS24_509, SWITCH_DELAY, THRESHOLD, V24_HEIGHT,
    PqCombinedTest,
)
from test_framework.util import append_config, assert_equal

from pqexplorer.rpc import EXPLORER_METHODS, FAUCET_METHODS, FAUCET_PQ_METHODS, whitelist  # pqx_scenario puts the repository on the path


class PqxDevnet(PqxScenario):
    def set_test_params(self):
        super().set_test_params()

    def setup_network(self):
        self.options.scheme = "mldsa65"
        self.options.order = "513is"
        self.control = Path(self.options.control)
        (self.control / "cmd").mkdir(parents=True, exist_ok=True)
        (self.control / "done").mkdir(parents=True, exist_ok=True)
        self.objects = {}
        self.pqmn_height, self.bls24_height, self.pqcl_height = 400, 22 * DKG_INTERVAL, 576
        self.enforce_height = -1
        self.pq_height = None
        common = [
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            f"-pqmnactivationheight={self.pqmn_height}",
            f"-bls24activationheight={self.bls24_height}",
            f"-bls24switchdelay={SWITCH_DELAY}",
            "-llmqplatformbls24=none",
            f"-pqclactivationheight={self.pqcl_height}",
            f"-pqclparams=mldsa65:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:-1:-1",
            "-debug=pqcl", "-debug=chainlocks",
        ]
        for i, args in enumerate(self.extra_args):
            args.extend(common)
            if i != 1:
                args.append("-txindex=1")

        allowed = {"explorer": whitelist(EXPLORER_METHODS),
                   "faucet": whitelist(sorted(set(FAUCET_METHODS) | set(FAUCET_PQ_METHODS)))}
        self.creds = {user: secrets.token_urlsafe(24) for user in allowed}
        listen = ["-rpcbind=0.0.0.0", "-rpcallowip=0.0.0.0/0", "-rpcwhitelistdefault=0"]
        users = {user: [f"-rpcauth={rpcauth(user, self.creds[user])}", f"-rpcwhitelist={user}:{methods}"] for user, methods in allowed.items()}
        self.extra_args[0].extend(listen + users["explorer"] + users["faucet"])
        self.extra_args[1].extend(listen + users["explorer"])
        creds_file = self.control / "creds.json"
        creds_file.touch(mode=0o600)
        creds_file.write_text(json.dumps({"users": self.creds, "whitelist": allowed}))
        super(PqCombinedTest, self).setup_network()

    def state(self, stage):
        state = super().state(stage)
        state["heights"].update(enforce=-1, pq=self.pq_height)
        return state

    def faucet_wallets(self, load):
        """The faucet's ordinary wallet from the first hold, its post-quantum wallet once outputs are active"""
        node = self.nodes[0]
        if not load:
            return super().faucet_wallets(False)
        existing = {w["name"] for w in node.listwalletdir()["wallets"]}
        wanted = {"faucet": lambda w: w.getnewaddress()}
        if node.getpqinfo()["active"]:
            # ML-DSA-44: a key that signs without a state
            wanted["faucetpq"] = lambda w: w.pqgetnewaddress("", "mldsa")
        for name, new_address in wanted.items():
            if name in existing:
                node.loadwallet(name)
                continue
            node.createwallet(wallet_name=name, descriptors=True)
            address = new_address(node.get_wallet_rpc(name))
            for _ in range(20 if name == "faucet" else 2):
                self.wallet().sendtoaddress(address, 25 if name == "faucet" else 5)
            self.sync_mempools()
            self.mine_transactions()
            self.note(name, {"address": address})

    def stage_outputs(self):
        """Stage D: every node gets -pqvbparams and is restarted while nothing is mined"""
        node = self.nodes[0]
        height = node.getblockcount()
        self.pq_height = (height + 60) // 10 * 10
        line = f"pqvbparams=pq:0:9999999999:{self.pq_height}:10:8"
        self.log.info(f"Stage D: {line} on every node, from height {height}")
        for mn in self.mninfo:
            append_config(mn.get_node(self).datadir_path, [line])
            self.stop_node(mn.nodeIdx)
            self.start_masternode(mn)
        for i in (1, 0):
            append_config(self.nodes[i].datadir_path, [line])
            self.restart_node(i)
        for i in range(1, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")
        for n in self.nodes:
            assert_equal(n.getdeploymentinfo()["deployments"]["pq"]["bip9"]["min_activation_height"], self.pq_height)
        self.mine_to(self.pq_height)
        assert node.getpqinfo()["active"], node.getpqinfo()
        self.chainlocked_tip(SCHEME_BLS24_509)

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

        self.log.info("BLS24-509 keys; certificates become active and no attestation key is registered")
        self.mine_to(self.bls24_height)
        assert node.getdeploymentinfo()["deployments"]["bls24"]["active"]
        self.register_bls24_keys()
        self.mine_to(self.pqcl_height)
        status = node.pqcl("status")
        assert status["active"] and status["registeredKeys"] == 0 and not status["enforced"], status
        self.chainlocked_tip(SCHEME_BLS12_381)
        self.one_chain()
        self.special_transactions()
        if self.hold("preswitch") == "stop":
            return

        for _ in range(2):
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=112)
        switch_height = self.decide_bls24_switch(node)
        self.mine_to(switch_height + 2)
        self.chainlocked_tip(SCHEME_BLS24_509)
        self.note("islock_after_switch", self.islock_check("after the switch", None))
        self.one_chain()
        if self.hold("switched") == "stop":
            return

        self.stage_outputs()
        self.pq_outputs()
        self.one_chain()
        self.chainlocked_tip(SCHEME_BLS24_509)
        self.special_transactions()
        self.hold("outputs")


if __name__ == '__main__':
    PqxDevnet().main()
