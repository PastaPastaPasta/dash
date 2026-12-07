# pq-explorer

A block explorer and faucet for the experimental post-quantum Dash devnet. It talks only to
`dashd`'s JSON-RPC and keeps its own index, so it shows what other explorers cannot parse yet:

- post-quantum addresses (`tdash1x…` on a devnet) with balance, unspent outputs and history;
- post-quantum spends: the key type of the script that signed, signature and witness sizes,
  the size with and without the witness;
- special transactions with their payload as the node decodes it, including the new types 13
  (attestation key), 17 (BLS24-509 operator key) and 19 (lattice keys);
- masternodes with the keys each has registered, active quorums, deployments and the
  BLS24-509 switch;
- finality: which blocks are ChainLocked and by what (a quorum on BLS12-381, a quorum on
  BLS24-509, or an ML-DSA-65 certificate with its signers against the threshold), and the
  InstantSend lock of a transaction;
- a faucet that pays a fixed amount to any valid address.

It is one process and one container: an indexer thread, a web server, SQLite. It is written in
Python with the standard library only. There is nothing to install and no build step, the image
is the base image plus about 3,000 lines of source, and the pages make no request to any other
host (no CDN, fonts or analytics).

The network it was built for is experimental and in planning. Nothing it shows is scheduled on
mainnet, and its coins have no value.

## Run it next to a `dashd`

The node must be the build that runs the devnet (developed against
`dashpay/dashd:24.1.0-devpr8310.6e96d22a-nonguix`), and it must keep every witness (no
`-prunewitness`: the key type of a spend is read from its witness). It does not need
`-addressindex`, `-spentindex` or `-rpcserialversion`. `-txindex=1` is optional: without it every
page works from the explorer's own index, except that while the first indexing runs, a
transaction in a block not yet indexed is "not found" until the index reaches it.

### 1. Two RPC users on the node, each limited to what it needs

```sh
install -d -m 700 -o 10001 -g 10001 /etc/pq-explorer
docker run --rm -v /etc/pq-explorer:/out pq-explorer node-config /out
```

(or `python3 -m pqexplorer node-config /etc/pq-explorer` from the source). It writes the two
passwords to `/etc/pq-explorer/explorer` and `/etc/pq-explorer/faucet` (mode 0400; it keeps
files that are already there) and prints the lines for the node's `dash.conf`:

```ini
rpcauth=explorer:<salt>$<hash>
rpcwhitelist=explorer:getblockchaininfo,getblockhash,getblock,getrawtransaction,getrawmempool,getbestchainlock,getdeploymentinfo,getpqinfo,validateaddress,decodescript,protxlist,protxinfo,protxpq_status,quorumlistextended,masternodecount,pqclstatus,pqclgetcert
rpcauth=faucet:<salt>$<hash>
rpcwhitelist=faucet:sendtoaddress,getbalances
rpcwhitelistdefault=0
```

`rpcwhitelistdefault=0` lets every other user (your own `rpcuser`, scripts) keep every method.
The node reads these lines when it starts. The explorer's list changes nothing on the node: it
reads the chain, the mempool, the masternode list, quorums and certificates. `protxlist` is how
`dashd` writes `protx list` in a whitelist. The faucet's user can pay and read balances, nothing
else, but **`dashd` limits users by method, not by wallet**: the faucet's password can pay from
every wallet loaded on the node, not only the faucet's. The explorer itself calls only the
methods on these lists and only the wallet named in `PQX_FAUCET_WALLET`; keep its password files
readable by uid 10001 alone.

### 2. The faucet's wallet

```sh
dash-cli -named createwallet wallet_name=faucet load_on_startup=true
dash-cli -rpcwallet=faucet getnewaddress        # send the faucet's coins here
```

Keep only what the faucet may give away in this wallet. With a second wallet loaded, a wallet
call that names no wallet (`dash-cli getnewaddress` without `-rpcwallet`) fails on the node:
check that nothing on that node relies on that before you create it. To run without a faucet,
leave `PQX_FAUCET_RPC_URL` unset: the page and the menu entry are gone.

### 3. The container

```sh
docker build -t pq-explorer .
docker run -d --name pq-explorer --restart unless-stopped \
  --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v pq-explorer-data:/data -v /etc/pq-explorer:/run/secrets:ro \
  -e PQX_LISTEN_HOST=127.0.0.1 -e PQX_LISTEN_PORT=8080 \
  -e PQX_RPC_URL=http://127.0.0.1:19998 \
  -e PQX_RPC_USER=explorer -e PQX_RPC_PASSWORD_FILE=/run/secrets/explorer \
  -e PQX_FAUCET_RPC_URL=http://127.0.0.1:19998 \
  -e PQX_FAUCET_RPC_USER=faucet -e PQX_FAUCET_RPC_PASSWORD_FILE=/run/secrets/faucet \
  -e PQX_FAUCET_WALLET=faucet \
  -e PQX_NETWORK_NAME=pq-devnet \
  -e PQX_PROXY_HOPS=1 \
  pq-explorer
```

With `--network host` the container reaches the node's RPC where the host does and listens on
the host's `127.0.0.1:8080` only. No secret is in the repository or the image. The container
runs as uid 10001 and writes only to `/data`.

Without Docker: unpack the source and run `python3 -m pqexplorer` with the same environment
(Python 3.10 or later, nothing else).

The first start indexes the chain from the genesis block (about 200 blocks a second on the
development machine); the pages work meanwhile and say how far the index is.

### Configuration

| Variable | Default | |
|---|---|---|
| `PQX_RPC_URL` | required | `http://host:port` of the node's RPC |
| `PQX_RPC_USER`, `PQX_RPC_PASSWORD` or `PQX_RPC_PASSWORD_FILE` | | the explorer's RPC user |
| `PQX_NETWORK_NAME` | `devnet` | shown in the header and titles |
| `PQX_UNIT` | `tDASH` | the unit written after amounts |
| `PQX_DATA_DIR` | `/data` | `index.sqlite` and `faucet.sqlite` |
| `PQX_LISTEN_HOST`, `PQX_LISTEN_PORT` | `0.0.0.0`, `8080` | |
| `PQX_BASE_PATH` | none | the sub-path the site is served under, e.g. `/explorer` |
| `PQX_PROXY_HOPS` | `0` | how many reverse proxies are in front (see below) |
| `PQX_FAUCET_RPC_URL` | none | set it to switch the faucet on |
| `PQX_FAUCET_RPC_USER`, `PQX_FAUCET_RPC_PASSWORD` or `…_FILE` | | the faucet's RPC user |
| `PQX_FAUCET_WALLET` | required with a faucet | the wallet it pays from |
| `PQX_FAUCET_AMOUNT` | `1` | what one request gets |
| `PQX_FAUCET_ADDRESS_COOLDOWN` | `3600` | seconds before one address is paid again |
| `PQX_FAUCET_IP_COOLDOWN` | `600` | seconds before one network address (IPv4 address, IPv6 /64) is served again |
| `PQX_FAUCET_DAILY_CAP` | `500` | the most the faucet gives out in any 24 hours |
| `PQX_FAUCET_PQ_WALLET` | none | a second wallet to pay from post-quantum outputs (see below) |
| `PQX_FAUCET_PQ_FEE` | `0.001` | the fee of such a payment |
| `PQX_LOG_LEVEL` | `INFO` | |

### Behind a reverse proxy, at a sub-path

Set `PQX_BASE_PATH` to the sub-path. Every link, form and asset carries it, and the server
answers with or without the prefix, so the proxy may strip it or pass it on.

```nginx
location /explorer/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

**`PQX_PROXY_HOPS` decides whose address the faucet's limits count.** With `0` it is the
address of the connection, which behind a proxy is the proxy: every visitor shares one limit.
With `1` it is the last entry of `X-Forwarded-For`, the one your proxy wrote. Set it to the
number of proxies of your own in front, and never above: a visitor can write the earlier
entries themselves. Keep the listening port on `127.0.0.1`, so that the proxy is the only
way in: whoever reaches the port directly can write the entry the proxy would.

### Health

`GET /health` (also under the sub-path) answers 200 with
`{"status":"ok","node_reachable":true,"node_height":…,"indexed_height":…,"synced":true}` and 503
when the node does not answer. The image has a `HEALTHCHECK` on it.

### Data

- `index.sqlite` is the index. It can be deleted at any time and is built again. It follows
  reorganisations, continues where it stopped after a restart, and starts again by itself if
  the node is on another chain (a devnet that was reset).
- `faucet.sqlite` holds the faucet's payments, which its limits are computed from. Keep it:
  without it the limits start from nothing.

## The faucet's limits

One request pays `PQX_FAUCET_AMOUNT`, and that amount comes from configuration alone. A request
is served if

- the address is valid on the node's chain (the node decides, with `validateaddress`; the
  address goes to the wallet in the node's own spelling);
- that address was not paid in the last `PQX_FAUCET_ADDRESS_COOLDOWN` seconds;
- that network address was not served in the last `PQX_FAUCET_IP_COOLDOWN` seconds;
- the last 24 hours' payments plus this one stay within `PQX_FAUCET_DAILY_CAP`.

A payment that the wallet refused does not count. One whose outcome is not known (the node did
not answer in time) counts as paid, and is never sent a second time. The page shows the
balance, what is left for the day, and that the coins have no value.

To fund it, send coins to an address of the faucet's wallet. To stop it, unset
`PQX_FAUCET_RPC_URL` or empty the wallet.

### Optional: paying from a post-quantum output

Off by default. With `PQX_FAUCET_PQ_WALLET=<name>` the faucet first tries to pay from one
confirmed post-quantum output of that second wallet (the change goes back to the same address),
so that a visitor sees a post-quantum spend arrive. If no such output is ready it pays from the
ordinary wallet as always. One output serves one payment per block, so fund several:

```sh
dash-cli createwallet faucetpq
dash-cli -rpcwallet=faucetpq pqgetnewaddress "" mldsa     # or slhdsa
dash-cli sendtoaddress <that address> 5                   # repeat: one output per payment per block
```

and give the faucet's RPC user the longer list that `rpc-methods` prints
(`createrawtransaction,getbalances,listunspent,pqgetwalletinfo,sendrawtransaction,sendtoaddress,signrawtransactionwithwallet`).

- The faucet never switches stateful signing on, and it does not use a wallet for which the
  node reports `stateful_allowed` as anything but `false`. Do not run `pqsetstateful` on this
  wallet.
- A spend from a post-quantum output is mined only if the miner asks for its block template
  with the `pq` rule (`getblocktemplate '{"rules":["pq"]}'`). Without that such payments stay
  in the mempool.
- The cost of such a payment is the amount plus `PQX_FAUCET_PQ_FEE`, never more.

## What the pages show, and where it comes from

Every value is a field of an answer of the node, with four exceptions that the explorer works
out and that are requests to Core (see the report):

| Shown | Worked out from |
|---|---|
| Key type of a post-quantum spend | the first byte of each public key in the leaf script (`txinwitness[-2]`, disassembled by the node's `decodescript`): `0x01` SHRINCS, `0x02`/`0x03` secp256k1, `0x10` SLH-DSA-SHA2-128s, `0x20` ML-DSA-44 |
| A transaction's size without its witness | `(weight - size) / 3`, the node's own definition of weight |
| ML-DSA parameter set of a lattice masternode key | the role: owner 87, voting 44, operator 65 |
| Curve of a quorum type | the type's name (`…_bls24`), and `pqcl status` for the attestation committee |

Finality of an older block is read from the coinbase payloads the explorer indexed (the best
ChainLock a later block carries, and its scheme) and from `pqcl getcert <height>`.

## Development and tests

```sh
cd tests && python3 -m unittest            # 59 tests, about a minute, no node needed
```

- `tests/test_indexer.py`: the indexer over answers recorded from a regtest node, through a
  reorganisation (a block with five post-quantum spends is given up, three empty blocks take
  its place, the spends are mined again), a restart, and a reset chain.
  `tests/record_reorg_fixture.py` records that fixture from the node image.
- `tests/test_faucet.py`: every limit, concurrent requests, what is not an address, payments
  of unknown outcome, the post-quantum path, and that a payment is never sent twice.
- `tests/test_web.py`: pages, the sub-path, headers, the faucet form.
- `tests/test_pages.py`: the pages over answers recorded from a regtest network with five
  masternodes holding every key, quorums on BLS24-509 and certificates, and from one in the
  devnet's state (no attestation key, certificates never enforced), before and after the switch.
- `tests/test_node_config.py`: the passwords and the `dash.conf` lines of `node-config`.

End to end, against a regtest network that makes every object the pages show (needs Docker,
the node image with Python added, and the functional tests of Dash Core at the image's commit):

```sh
docker build -f e2e/Dockerfile.regtest -t pqx-regtest:local e2e
git -C <dash checkout> archive 6e96d22a04f test/functional | tar -x -C /tmp/core-tests
CORE_TESTS=/tmp/core-tests e2e/run_network.sh           # 7 nodes in one container, a few minutes
python3 e2e/ctl.py wait stage=shadow
python3 e2e/test_e2e.py                                  # or --url <explorer> for a running one
```

The devnet's own state, with the explorer as it is deployed: on a plain node of its own (the
devnet's image, the network's consensus options, `-txindex`, fed by one node of the network, the
faucet's wallet on it funded from that node's wallet). No attestation key, certificates active and
never enforced, the switch to BLS24-509, then post-quantum outputs scheduled by `-pqvbparams` and
every node restarted (stage D), the plain node included. As root, on a host of its own:

```sh
SCENARIO=pqx_devnet NETWORK=host PORTSEED=<n> CORE_TESTS=/tmp/core-tests e2e/run_network.sh
python3 e2e/ctl.py wait stage=preswitch && python3 e2e/ctl.py clock
e2e/run_plain_node.sh                                    # plain node on 127.0.0.1:39270, explorer on 127.0.0.1:8080
RPC_PORT=<node 0's RPC port> python3 e2e/test_devnet.py --url http://127.0.0.1:8080
```

`e2e/run_proxy.sh` puts one nginx in front of an explorer, to check the faucet's limits behind a
proxy (`PQX_PROXY_HOPS=1`).

`e2e/ctl.py` drives the network while it holds (`mine`, `send`, `islock`, `chainlock`, …).
`e2e/shots.mjs` takes the screenshots.

## Layout

```
pqexplorer/   rpc.py      JSON-RPC client with a fixed list of methods
              indexer.py  follows the chain into SQLite; mempool view
              db.py       the index: blocks, transactions, outputs, address history
              node.py     what the pages ask the node, with short caches
              pages.py    the pages        ui.py, html.py   components, escaping
              pq.py       what is worked out about a post-quantum spend
              faucet.py   the faucet and its limits
              web.py      HTTP: routes, static files, the faucet form, /health
tests/        unit tests and recorded fixtures
e2e/          the regtest network, the end-to-end test, screenshots
```
