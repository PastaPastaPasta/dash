#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A shared masternode and the P-384 operator key.

A shared masternode has no owner key: what its operator is, its share owners decide
together. So do they decide its P-384 operator key (ProUpP384Tx version 4), which is the
only way such a masternode gets one after the exclusive stage has started: when it is
registered then, and when its share owners have handed it to another operator.
"""

import base64

from feature_masternode_shares import MasternodeSharesTest, EVO_SHARES_MIN_ACTIVATION_HEIGHT
from test_framework.messages import COIN, tx_from_hex
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, p2p_port

DKG_DELAY = 4
SIGNING_DELAY = 8
EXCLUSIVE_DELAY = 20


class P384SharedMasternodeTest(MasternodeSharesTest):
    def set_test_params(self):
        super().set_test_params()
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:{self.mocktime}:999999999999:{EVO_SHARES_MIN_ACTIVATION_HEIGHT}:10:8:6:5:0")
            # the exclusive stage as soon as its delay is over: this test is about who signs, not about the switch
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:1:0:0")

    def mine(self):
        self.bump_mocktime(10 * 60 + 1)
        return self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]

    def stage(self):
        return self.nodes[0].getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage']

    def state(self, protx_hash):
        return self.nodes[0].protx('info', protx_hash)['state']

    def shares(self):
        node = self.nodes[0]
        return [{"amount": amount * COIN, "refundAddress": node.getnewaddress(), "ownerAddress": node.getnewaddress()}
                for amount in (600, 400)]

    def key_by_share_owners(self, protx_hash, secret):
        """The share owners give the masternode a P-384 key: prepared, signed by each, combined and sent"""
        node = self.nodes[0]
        prepared = node.protx('update_p384_key', protx_hash, secret, 'owner', self.fees.pop())
        signed = node.protx('shared_sign', prepared)
        assert_equal(signed['type'], 'p384Key')
        assert_equal(signed['terms']['version'], 4)
        assert_equal(sorted(s['shareIndex'] for s in signed['signatures']), [0, 1])
        return prepared, signed['signatures']

    def run_test(self):
        node = self.nodes[0]
        self.disconnect_nodes(0, 1)
        for name in ('v24', 'evo_shares', 'p384tvrf'):
            self.activate(name)
        self.fees = [node.getnewaddress() for _ in range(12)]
        node.sendmany("", {address: 1 for address in self.fees})
        self.mine()
        protx_hash, _ = self.register_shared(node, self.shares(), 10)
        assert 'pubKeyOperatorP384' not in self.state(protx_hash)

        self.log.info("The share owners of a shared masternode give it its P-384 operator key, all of them")
        key = node.p384('generate')
        prepared, sigs = self.key_by_share_owners(protx_hash, key['secret'])
        assert_raises_rpc_error(None, "requires a signature from every share", node.protx, 'shared_combine', prepared, sigs[:1], True)
        swapped = [{"shareIndex": 0, "signature": sigs[1]["signature"]}, {"shareIndex": 1, "signature": sigs[0]["signature"]}]
        assert_raises_rpc_error(None, "bad-protx-p384-share-sig", node.protx, 'shared_combine', prepared, swapped, True)
        # the form by an owner key is not for a masternode that has none
        owner_form = tx_from_hex(prepared)
        payload = owner_form.vExtraPayload
        assert_equal(int.from_bytes(payload[:2], 'little'), 4)
        owner_form.vExtraPayload = (3).to_bytes(2, 'little') + payload[2:-1] + bytes([65]) + base64.b64decode(sigs[0]["signature"])
        signed_owner_form = node.signrawtransactionwithwallet(owner_form.serialize().hex())['hex']
        assert_equal(node.testmempoolaccept([signed_owner_form])[0]['reject-reason'], 'bad-protx-p384-auth')
        node.protx('shared_combine', prepared, sigs, True)
        self.mine()
        assert_equal(self.state(protx_hash)['pubKeyOperatorP384'], key['public'])

        self.log.info("In the exclusive stage they hand it to another operator, and give that operator its key")
        while self.stage() != 'exclusive':
            self.mine()
        new_bls = node.bls('generate')
        rotation = node.protx('shared_update_registrar_prepare', protx_hash, new_bls['public'], "", self.fees.pop())
        node.protx('shared_combine', rotation['tx'], node.protx('shared_sign', rotation['tx'])['signatures'], True)
        self.mine()
        handed_over = self.state(protx_hash)
        assert_equal(handed_over['pubKeyOperator'], new_bls['public'])
        assert_greater_than(handed_over['PoSeBanHeight'], 0)
        assert 'pubKeyOperatorP384' not in handed_over
        # the new operator's BLS key gives it no P-384 key and revives nothing
        new_key = node.p384('generate')
        assert_raises_rpc_error(-1, "bad-protx-p384-auth", node.protx, 'update_p384_key', protx_hash, new_key['secret'],
                                new_bls['secret'], self.fees.pop())
        assert_raises_rpc_error(-1, "bad-protx-p384-auth-required", node.protx, 'update_service', protx_hash,
                                [f"127.0.0.1:{p2p_port(10)}"], new_bls['secret'], "", self.fees.pop())
        prepared, sigs = self.key_by_share_owners(protx_hash, new_key['secret'])
        node.protx('shared_combine', prepared, sigs, True)
        self.mine()
        assert_equal(self.state(protx_hash)['pubKeyOperatorP384'], new_key['public'])
        node.protx('update_service', protx_hash, [f"127.0.0.1:{p2p_port(10)}"], new_key['secret'], "", self.fees.pop())
        self.mine()
        assert_equal(self.state(protx_hash)['PoSeBanHeight'], -1)

        self.log.info("A shared masternode registered in the exclusive stage gets its key the same way")
        late_hash, _ = self.register_shared(node, self.shares(), 11)
        late_key = node.p384('generate')
        prepared, sigs = self.key_by_share_owners(late_hash, late_key['secret'])
        node.protx('shared_combine', prepared, sigs, True)
        self.mine()
        assert_equal(self.state(late_hash)['pubKeyOperatorP384'], late_key['public'])


if __name__ == '__main__':
    P384SharedMasternodeTest().main()
