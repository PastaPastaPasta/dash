#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A P-384 quorum forms under the misbehaviour that DIP-0006 tolerates.

One member of a 5-member quorum with a threshold of 3 misbehaves in each DKG, once at the lowest
member index and once at the highest: the certificate of the final commitment is made from the
lowest signers, so a member at a low index is the one whose evaluation would be taken. With four
members that behave, the quorum has to form every time, with the misbehaving member valid or not
as the error has it, and the BLS quorum of the same round is the control.

Last, the case in which no P-384 quorum may form: enough signers, too few of them valid.
"""

from test_framework import tvrf
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

ACTIVATION_HEIGHT = 300
DKG_DELAY = 20
SIGNING_DELAY = 68
LLMQ_TEST = 100
LLMQ_P384 = 120
P384_NAME = "llmq_p384_chainlocks"
CYCLE = 24

# what the member does, and whether the others keep it as a valid member
CASES = [
    (("contribution-omit",), False),
    (("contribution-lie",), True),
    (("contribution-lie", "contribution-invalid"), True),
    (("contribution-lie", "justify-omit"), False),
    (("contribution-lie", "justify-lie"), False),
    (("complain-lie",), True),
    (("commit-omit",), True),
    (("commit-lie",), True),
]


class LLMQP384DKGErrorsTest(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(6, 5)
        self.set_dash_llmq_test_params(5, 3)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:-1")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def p384_session(self, node):
        [status] = [s['status'] for s in node.quorum('dkgstatus', 2)['session'] if s['llmqType'] == P384_NAME]
        return status

    def run_dkg(self, errors):
        """One DKG of every quorum type. `errors` maps a member index of the P-384 session to the
        errors that member simulates. Returns the quorum hash and the members by index."""
        node = self.nodes[0]
        nodes = [node] + [mn.get_node(self) for mn in self.mninfo]
        self.bump_mocktime(1)
        self.generate(node, CYCLE - node.getblockcount() % CYCLE, sync_fun=lambda: self.sync_blocks(nodes))
        quorum_hash = node.getbestblockhash()

        def phase(number, messages=None):
            # The members' own sent flags say how many messages each of them has to receive. A
            # commitment that lies is sent and not taken, in every quorum type, so there the other
            # types cannot be waited for by their sent flags.
            lies = sum("commit-lie" in names for names in errors.values()) if messages == "receivedPrematureCommitments" else 0
            count = 0 if messages is None else self.llmq_size - lies if lies else None
            for name in (P384_NAME, "llmq_test") if lies else (P384_NAME,):
                self.wait_for_quorum_phase(quorum_hash, number, self.llmq_size, messages, count, self.mninfo,
                                           llmq_type_name=name, all_types=not lies)

        phase(1)
        order = self.p384_session(self.mninfo[0].get_node(self))['allMembers']
        members = [next(mn for mn in self.mninfo if mn.proTxHash == pro_tx_hash) for pro_tx_hash in order]
        for index, names in errors.items():
            for name in names:
                members[index].get_node(self).quorum('dkgsimerror', name, 100)
        self.wait_for_quorum_connections(quorum_hash, self.llmq_size - 1, self.mninfo, wait_proc=lambda: self.bump_mocktime(1),
                                         llmq_type_name=P384_NAME, all_types=True)
        for number, messages in ((2, "receivedContributions"), (3, "receivedComplaints"), (4, "receivedJustifications"),
                                 (5, "receivedPrematureCommitments")):
            self.move_blocks(nodes, 2)
            phase(number, messages)
        self.move_blocks(nodes, 2)
        phase(6)
        for index, names in errors.items():
            for name in names:
                members[index].get_node(self).quorum('dkgsimerror', name, 0)
        return quorum_hash, members

    def mine_commitments(self, quorum_hash, expect_p384=True):
        node = self.nodes[0]
        nodes = [node] + [mn.get_node(self) for mn in self.mninfo]
        self.wait_for_quorum_commitment(quorum_hash, self.mninfo, llmq_type=LLMQ_TEST)
        if expect_p384:
            self.wait_for_quorum_commitment(quorum_hash, self.mninfo, llmq_type=LLMQ_P384)
        self.wait_for_quorum_commitments_on_miner(quorum_hash, self.mninfo)
        self.bump_mocktime(1)
        node.getblocktemplate()
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(nodes))
        self.wait_for_quorum_list(quorum_hash, nodes, llmq_type_name="llmq_test")
        if expect_p384:
            self.wait_for_quorum_list(quorum_hash, nodes, llmq_type_name=P384_NAME)

    def heal(self, left_out):
        """A member that was left out of the quorums of a round is PoSe-banned for it (each quorum
        type counts). Its operator revives it; this test is not about PoSe."""
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        for mn in left_out:
            if node.protx('info', mn.proTxHash)['state']['PoSeBanHeight'] != -1:
                node.protx('update_service', mn.proTxHash, [f'127.0.0.1:{mn.nodePort}'], mn.keyOperator, "", self.fee_addresses.pop())
        # without an InstantSend lock a transaction is mined once it is ten minutes old
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        for _ in range(CYCLE):
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.no_op)
        self.sync_all()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        assert_equal(node.masternode('count')['enabled'], len(self.mninfo))
        self.mine_until_mns_confirmed_for_next_dkg()

    def test_case(self, names, stays_valid, index):
        node = self.nodes[0]
        self.log.info(f"Member {index} of 5: {' and '.join(names)}")
        quorum_hash, members = self.run_dkg({index: names})
        self.mine_commitments(quorum_hash)
        info = node.quorum('info', LLMQ_P384, quorum_hash)
        assert_equal([m['proTxHash'] for m in info['members']], [mn.proTxHash for mn in members])
        assert_equal([m['valid'] for m in info['members']], [i != index or stays_valid for i in range(self.llmq_size)])
        # The certificate of the mined commitment is made by the lowest signers that are valid members
        commitment = self.mined_commitment(info['minedBlock'])
        signers, valid = self.bits(commitment['signers']), self.bits(commitment['validMembers'])
        signs = not names[0].startswith("commit-")
        assert_equal(signers, [i != index or signs for i in range(self.llmq_size)])
        assert_equal(valid, [m['valid'] for m in info['members']])
        size, evals = tvrf.parse_certificate(bytes.fromhex(commitment['quorumSig']))
        assert_equal(size, self.llmq_size)
        assert_equal(sorted(evals), [i for i in range(self.llmq_size) if signers[i] and valid[i]][:self.llmq_threshold])
        if not stays_valid:
            # the member that was left out signed the commitment all the same
            assert signers[index] and index not in evals
            self.heal([members[index]])

    def mined_commitment(self, block_hash):
        [commitment] = [tx['qcTx']['commitment'] for tx in self.nodes[0].getblock(block_hash, 2)['tx']
                        if tx['type'] == 6 and tx['qcTx']['commitment']['llmqType'] == LLMQ_P384]
        return commitment

    def bits(self, hex_bits):
        data = bytes.fromhex(hex_bits)
        return [bool(data[i // 8] & (1 << (i % 8))) for i in range(self.llmq_size)]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.fee_addresses = [node.getnewaddress() for _ in range(len(CASES) * 2)]
        for address in self.fee_addresses:
            node.sendtoaddress(address, 1)
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        self.generate(node, ACTIVATION_HEIGHT + DKG_DELAY - node.getblockcount())
        self.mine_until_mns_confirmed_for_next_dkg()

        self.log.info("Every member behaves")
        quorum_hash, _ = self.run_dkg({})
        self.mine_commitments(quorum_hash)
        assert all(m['valid'] for m in node.quorum('info', LLMQ_P384, quorum_hash)['members'])

        for names, stays_valid in CASES:
            for index in (0, self.llmq_size - 1):
                self.test_case(names, stays_valid, index)

        self.log.info("Three signers of which one is a valid member: the BLS quorum forms, the P-384 quorum does not")
        # members 0 and 1 are left out and sign, members 2 and 3 are valid and do not sign
        quorum_hash, members = self.run_dkg({0: ("contribution-omit",), 1: ("contribution-omit",),
                                             2: ("commit-omit",), 3: ("commit-omit",)})
        aggregator = members[4].get_node(self)
        self.mine_commitments(quorum_hash, expect_p384=False)
        self.generate(node, 2, sync_fun=lambda: self.sync_blocks())
        assert quorum_hash not in node.quorum('list')[P384_NAME]
        assert not self.node_has_quorum_commitment(aggregator, quorum_hash, LLMQ_P384)
        with open(aggregator.debug_log_path, encoding='utf8') as log:
            assert "1 of 3 signers are valid members, too few for the quorum certificate" in log.read()


if __name__ == '__main__':
    LLMQP384DKGErrorsTest().main()
