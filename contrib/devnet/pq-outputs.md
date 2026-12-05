# Switching on post-quantum outputs on a devnet that has the other features active

For a devnet on which lattice masternode keys (`pqmn`), the quorums on BLS24-509 (`bls24`) and
ChainLock certificates (`pqcl`) are active and the certificates are enforced. One option, given
to every node, schedules the outputs (`pq`): addresses that begin with `tds1z`, spent through a
witness, with SHRINCS, SLH-DSA, ML-DSA-44 and hybrid keys. No new build is needed.

`test/functional/feature_pq_combined_outputs.py` runs everything this page says on regtest.

## 1. The option

The same line in `dash.conf` of **every** node (wallet, miner, masternodes, full nodes, seeds). It
is consensus.

```
pqvbparams=pq:0:9999999999:<H>:10:8
```

`<H>` is the height at which the outputs become active:

- a multiple of 10;
- above the height at which the certificates are enforced, and above the present height by the
  time the roll in section 3 takes, plus 100 blocks.

Nothing else is set. In particular **not** `pqvbparams=pq_lockdown:…` and **not**
`adaptiveblocksize` (section 6).

How it activates: the miner sets a bit in its blocks from the moment it runs with the option
(a devnet counts no such bit below height 2018).
After ten blocks in a row that start at a height that is a multiple of 10, of which eight carry
the bit, the deployment is locked in. It is active from `<H>`, and not before, however early it
was locked in.

## 2. How the devnet mines: find out before the roll

A transaction that spends a post-quantum output carries a witness. The node puts such a
transaction into a block template only for a client that names the rule `pq`. Which of the
three cases below applies is seen in the command line or configuration of the miner's
container.

**a. The miner calls a generate RPC** (`dash-cli … generatetoaddress`, `generatetodescriptor`
or `generateblock`, usually in a loop, against the RPC port of a node). Nothing to do: these
RPCs build the block in the node, with the witness transactions. The node they call must have
the option like every other node.

**b. The miner is a program that calls `getblocktemplate`** (a CPU miner or a pool program with
an RPC URL, user and password). It must send

```
getblocktemplate {"rules": ["pq"]}
```

and it must take each transaction's id from the entry's `hash` field, not by hashing `data`:
`data` then holds the witness, which the id does not cover in that form. To see what such a
miner is given, with a spend of a post-quantum output waiting in the mempool:

```
dash-cli getblocktemplate                       # "transactions" is without the spend
dash-cli getblocktemplate '{"rules":["pq"]}'    # "transactions" has it; entries carry "weight"
```

Both answers list `pq` under `rules` and carry `weightlimit` 8000000 and `witnesslimit`
4000000 beside `sizelimit` 2000000. A miner that cannot be made to send the rule mines blocks
without witness transactions: they are locked by InstantSend and never confirmed. Mine with
case a instead.

**c. The miner's container runs its own `dashd`** (it has a data directory and a P2P port of
its own). Then it is one more node: it gets the option like every other, in this and in every
other roll of options, and something still calls a generate RPC or `getblocktemplate` on it,
which is case a or b.

## 3. The roll

A node with the option asks its peers for transactions and blocks in the form with witnesses,
and a node without the option does not answer such a request. Measured on regtest:

- a node with the option gets **no transaction** from a node without it;
- a node with the option gets a block from a node without it only where that node sends the
  block unasked, as a compact block. A block that it has to ask for it does not get: a node
  with the option that is **behind**, as every node is after a restart while blocks are mined,
  stays behind until it asks a peer that has the option;
- the other direction is not affected: a node without the option gets transactions and blocks
  from every node.

Nothing forks in any of this. To have no node behind at all:

1. **Stop the miner.** No block is mined during the roll, so no node falls behind.
2. Add the line to every node and restart it, in any order. If the miner cannot be stopped,
   restart the node that mines first, then the wallet node, then the masternodes without
   pauses, and expect a node that comes back behind to stay there until it asks a peer that
   has the option; restart it once more when most nodes have the option.
3. On each node after its restart:

   ```
   dash-cli getdeploymentinfo | jq .deployments.pq
   ```

   `bip9.min_activation_height` is `<H>` and `bip9.status` is `started`. A node on which `pq` is
   missing or the height is another did not get the line.
4. Start the miner. Every node follows; InstantSend locks and certificates go on as before.
5. After at most 20 blocks, on any node: `bip9.status` is `locked_in` (`statistics.count` counts
   the blocks of the present ten that carry the bit, `signalling` shows them as `#`). If it stays
   `started` with a count of 0, the node that mines does not have the option.

Until `<H>` the option can be taken away again: a node restarted without the line follows the
chain as before, and so does one that gets it back. If the whole roll is to be undone, undo it
on every node before `<H>`.

A node that does not have the option at `<H>` goes on following the chain, also blocks that pay
to the new addresses, up to the block before the first one that holds a spend of such an
output. That block it marks invalid, and it stops there. Restarted with the line it follows the
chain again; no `-reindex` is needed.

## 4. After `<H>`: the check

```
dash-cli getpqinfo | jq .active                               # true
dash-cli createwallet pqonly false false "" false true
A=$(dash-cli -rpcwallet=pqonly pqgetnewaddress "" slhdsa)     # tds1z…
dash-cli -rpcwallet=<wallet with funds> sendtoaddress $A 1
```

Wait for one block. Then spend it; this wallet has no other coin, so the payment spends the
post-quantum output:

```
S=$(dash-cli -rpcwallet=pqonly sendtoaddress <any address> 0.5)
dash-cli getrawtransaction $S true | jq '{instantlock, vsize, weight, witness: .vin[0].txinwitness | length}'
```

`instantlock` is `true` within seconds (the lock is one of the quorums on BLS24-509). After the
next block:

```
dash-cli getrawtransaction $S true | jq '{confirmations, chainlock, blockhash}'
dash-cli getblock <blockhash> | jq '{height, size, strippedsize, weight, witnesses, chainlock}'
```

`confirmations` is at least 1 and, once the certificate of that height has formed, `chainlock`
is `true`. **If the transaction stays in `getrawmempool` while blocks are mined, the miner does
not name the rule** (section 2, case b).

The address types are `shrincs`, `slhdsa`, `hybrid`, `fallback` and `mldsa` (the second
argument of `pqgetnewaddress`). `getnewaddress` goes on giving the addresses it gave before.

## 5. What this build does not do with `pq` scheduled: for nodes with an open P2P port

- From the restart with the option a peer may send a message of up to 6,048,576 bytes of any
  type, and the witnesses of a transaction take many times their size in memory while it is
  read: one such `tx` message was measured at 283 MB of resident memory. On a node with little
  memory, keep the P2P port to the devnet's own nodes.
- A transaction that arrives before the post-quantum spend it spends from is not kept if it is
  larger than 100 kB, and its parent is asked for in a form the peer answers without witnesses.
  Such a payment arrives when it is announced again: relay of chains of large payments is
  slower.
- The address index (`-addressindex` and `getaddressbalance`, `getaddressutxos`,
  `getaddresstxids`, `getaddressdeltas`, `getaddressmempool`) does not know the new addresses.

## 6. Do not

- Do not set `permitp2pk` or `permitbaremultisig` on any node. This build refuses transactions
  that pay to a bare public key or a bare multisig. A node that takes and mines one makes the
  masternodes, which first see it in the block and cannot lock it, hold that block's ChainLock
  for ten minutes.
- Do not schedule `pq_lockdown`, and do not set `pqtesttripwirekey` or `pqlockdownsignal`
  (`setpqlockdownsignal`): they lead to the retirement of ECDSA, and none of the other features
  was run together with that.
- Do not set `adaptiveblocksize`: with `pq` scheduled, block templates and the generate RPCs
  fail on every node once about 1.5 MB of witness spends wait in the mempool.
- Do not set `pqmnpayoutheight`.
- Do not set `prunewitness` on a masternode or on a node that others synchronise from.
- Do not use `combinerawtransaction` on a transaction with post-quantum inputs: it drops their
  signatures. Pass on the hex that `signrawtransactionwithwallet` returned.
- Do not allow stateful signing in a wallet, and do not run a copy of a wallet file or of a data
  directory that holds post-quantum keys beside the original. The default, stateless signing,
  has neither problem.
- A masternode's withdrawal address and payout addresses stay P2PKH or P2SH: a `tds1z…` address
  is refused in both places.
