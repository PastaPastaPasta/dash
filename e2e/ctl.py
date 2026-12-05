#!/usr/bin/env python3
"""Send a command to the regtest network while it holds: ctl.py <op> [key=value ...]

  mine count=3      mine blocks (the nodes' clock moves with them)
  mine_tx           move the clock ten minutes and mine the mempool
  chainlock         mine a block and wait for its ChainLock on every node
  attest            mine until a block has a certificate
  send address=.. amount=1
  islock [txid=..]  wait for an InstantSend lock (of a new payment if no txid is given)
  clock             move the nodes' clock to the present, if it is behind
  rpc method=.. params='[..]' [node=0] [wallet=..]
  continue          go on to the next stage
  stop
"""
import json
import os
import sys
import time
import uuid

NET_DIR = os.environ.get("NET_DIR", "/dev/shm/pq-explorer/net")


def state():
    with open(f"{NET_DIR}/control/state.json") as f:
        return json.load(f)


def send(op, timeout=600, **args):
    name = f"{time.time_ns()}-{uuid.uuid4().hex[:6]}.json"
    tmp = f"{NET_DIR}/control/{name}.tmp"
    with open(tmp, "w") as f:
        json.dump({"op": op, **args}, f)
    os.replace(tmp, f"{NET_DIR}/control/cmd/{name}")
    done = f"{NET_DIR}/control/done/{name}"
    deadline = time.time() + timeout
    while not os.path.exists(done):
        if time.time() > deadline:
            raise TimeoutError(f"no answer to {op}")
        time.sleep(0.1)
    with open(done) as f:
        answer = json.load(f)
    os.unlink(done)
    if not answer["ok"]:
        raise RuntimeError(answer["error"])
    return answer["result"]


def clock():
    """Moves the nodes' clock to the present, if it is behind"""
    while True:
        behind = int(time.time()) - state()["mocktime"]
        if behind <= 0:
            return
        send("bump", seconds=min(3600, behind))


def wait_stage(stage, timeout=1800):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if state()["stage"] == stage:
                return state()
        except (OSError, ValueError):
            pass
        time.sleep(1)
    raise TimeoutError(f"the network did not reach stage {stage}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    args = {}
    for pair in sys.argv[2:]:
        key, _, value = pair.partition("=")
        try:
            args[key] = json.loads(value)
        except ValueError:
            args[key] = value
    if sys.argv[1] == "state":
        print(json.dumps(state(), indent=1))
    elif sys.argv[1] == "clock":
        clock()
    elif sys.argv[1] == "wait":
        print(wait_stage(args["stage"])["height"])
    else:
        print(json.dumps(send(sys.argv[1], **args), indent=1))
