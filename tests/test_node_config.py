"""python -m pqexplorer node-config: the passwords and the lines for the node's dash.conf"""

import contextlib
import hashlib
import hmac
import io
import os
import stat
import tempfile
import unittest

import support  # noqa: F401

from pqexplorer.__main__ import node_config
from pqexplorer.rpc import EXPLORER_METHODS, FAUCET_METHODS, FAUCET_PQ_METHODS, whitelist


def read(path):
    with open(path) as f:
        return f.read()


def run(directory, pq=False):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        node_config(directory, pq=pq)
    return out.getvalue()


class NodeConfigTest(unittest.TestCase):
    def test_each_user_gets_its_own_methods_and_a_password_only_its_owner_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            text = run(directory)
            lines = [line for line in text.splitlines() if not line.startswith("#")]
            self.assertEqual([line.split("=")[0] for line in lines], ["rpcauth", "rpcwhitelist", "rpcauth", "rpcwhitelist", "rpcwhitelistdefault"])
            self.assertIn(f"rpcwhitelist=explorer:{whitelist(EXPLORER_METHODS)}", lines)
            self.assertIn(f"rpcwhitelist=faucet:{whitelist(FAUCET_METHODS)}", lines)
            self.assertEqual(lines[-1], "rpcwhitelistdefault=0")
            for line in (lines[0], lines[2]):
                user, salted = line.split("=", 1)[1].split(":")
                salt, digest = salted.split("$")
                path = os.path.join(directory, user)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o400)
                password = read(path).strip()
                self.assertGreaterEqual(len(password), 40)
                self.assertEqual(hmac.new(salt.encode(), password.encode(), hashlib.sha256).hexdigest(), digest)
            self.assertNotIn(read(os.path.join(directory, "faucet")).strip(), text)

    def test_run_again_keeps_the_passwords_and_the_switch_adds_the_post_quantum_methods(self):
        with tempfile.TemporaryDirectory() as directory:
            run(directory)
            before = {user: read(os.path.join(directory, user)) for user in ("explorer", "faucet")}
            text = run(directory, pq=True)
            self.assertEqual(before, {user: read(os.path.join(directory, user)) for user in ("explorer", "faucet")})
            self.assertIn(f"rpcwhitelist=faucet:{whitelist(sorted(set(FAUCET_METHODS) | set(FAUCET_PQ_METHODS)))}", text)


if __name__ == "__main__":
    unittest.main()
