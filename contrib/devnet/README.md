# Registering the post-quantum keys of a devnet's masternodes

`pq_register.py` registers, for every masternode of a devnet, the three sets of keys that the
deployments `pqmn`, `bls24` and `pqcl` use:

| Subcommand | Needs active | What it registers |
|---|---|---|
| `keygen` | nothing | nothing: it makes the keys and writes them to files |
| `lattice` | `pqmn` | lattice owner, voting and operator keys (ML-DSA) and a withdrawal address for the collateral |
| `bls24` | `bls24` | the operator key on BLS24-509 |
| `attest` | `pqcl` | an ML-DSA-65 attestation key, made on the masternode itself |
| `status` | nothing | prints what the chain has for every masternode |

It talks JSON-RPC to one wallet node and to each masternode's node, and needs nothing but
Python 3 (standard library). Every subcommand can be run again: what the chain already has is
skipped, and a transaction that was sent and is not mined yet is waited for. A special
transaction is mined about ten minutes after it was sent on a network with ChainLocks, so a
subcommand waits for up to an hour; if it gives up, run it again.

It works for regular and for Evo masternodes; the commands it sends are the same.

## Before: the options of the network

The three deployments are scheduled by options that are consensus and must be the same on every
node before the first of the heights:

```
pqmnactivationheight=<height>
pqmnmnauthgrace=576
bls24activationheight=<height>
bls24switchdelay=48
llmqplatformbls24=none
pqclactivationheight=<height>
pqclparams=mldsa65:<size>:<threshold>:<cycle>:<enforce height or -1>:<freeze height or -1>
```

A node that does not run with them when the first lattice key registration is mined stops one
block below it, and needs the options and one start with `-reindex` afterwards.

## The CONFIG file

JSON; keep it at mode 0600, it holds the operator secrets.

```json
{
  "state": "pq-register-keys.json",
  "wallet": {"url": "http://127.0.0.1:19998/wallet/<wallet name>", "user": "<rpcuser>", "password": "<rpcpassword>"},
  "fee_amount": 0.05,
  "masternodes": [
    {
      "name": "masternode-1",
      "proTxHash": "<hex>",
      "rpc": {"url": "http://<host>:<rpcport>", "user": "<rpcuser>", "password": "<rpcpassword>"},
      "operator_bls_secret": "<hex>",
      "withdrawal_address": "<address>"
    }
  ]
}
```

Where each field comes from:

- `wallet`: the RPC of the node whose wallet holds the coins and the masternodes' owner keys. With
  more than one wallet loaded, name the wallet in the URL (`/wallet/<name>`).
- `proTxHash`: `protx list` on any node (`protx list valid true` for the whole records; the
  second argument is `true` or `false`, a `1` is an error).
- `rpc`: the RPC of the masternode's own node. It is used by `attest` (the attestation key is made
  on the masternode and never leaves it) and to show `masternode status`. It must answer from the
  host this script runs on; `attest` checks every one of them before it sends anything, and
  `status` says which answer.
- `operator_bls_secret`: the masternode's BLS12-381 operator secret, the value of
  `masternodeblsprivkey` in its `dash.conf`. It is in no wallet: copy it from each masternode.
  `bls24` and `attest` sign with it.
- `withdrawal_address` (optional): where the collateral may be spent to from `lattice` on, and
  nowhere else. Without it the script takes a new address of the wallet.
- `fee_amount` (optional): what each transaction's own fee address is funded with.
- `state` (optional): the file all keys are written to.

## What the wallet must hold

- `lattice`: the ECDSA **owner key** of every masternode (it signs the registration of the
  lattice keys; a key that is both owner and voting key is fine), and the **key of the
  collateral** (it consents to the withdrawal address; a collateral that is an output of the
  masternode's own registration transaction is the wallet's if the wallet funded it). If the
  collateral's key is elsewhere, make the consent with `protx pq_withdrawal_consent` and send
  the registration by hand with `protx pq_register`: the script does not do that.
- `bls24`, `attest`: nothing but coins for the fees.

The wallet must be unlocked while a subcommand runs.

## Order

1. `pq_register.py CONFIG keygen`, any time before the first height. It writes
   - the state file (every seed and secret; mode 0600), and
   - `conf/<name>.conf` for every masternode (mode 0600): two lines,
     `masternodepqkey=<seed>` and `masternodebls24privkey=<secret>`.

   Add each masternode's two lines to its `dash.conf` in the restart that brings the options
   above. A key that is configured and not registered yet is not used; once it is registered the
   node uses it without another restart. Nothing secret is printed unless `--show-secrets` is
   given.
2. After the `pqmn` height: `pq_register.py CONFIG lattice`. From then on the lattice owner seed
   in the state file controls the masternode: keep the file.
3. After the `bls24` height: `pq_register.py CONFIG bls24`. Once a masternode's key is mined its
   peers know it by that key, so its node must already run with `masternodebls24privkey` (step 1).
   The chain then decides by itself when ChainLocks move to the quorums on BLS24-509:
   `getdeploymentinfo`, `deployments.bls24`.
4. After the `pqcl` height: `pq_register.py CONFIG attest`.
5. `pq_register.py CONFIG status` at any time.

After `bls24`, `protx update_service` and `protx update_service_evo` for such a masternode take
the BLS24-509 secret as the operator key, and the lattice operator seed as their last argument.
Both are in the state file.

## Afterwards: post-quantum outputs

[pq-outputs.md](pq-outputs.md) says how the outputs (`pq`: the `tds1z…` addresses and the witness)
are switched on by an option on a devnet on which the three deployments above are active.
