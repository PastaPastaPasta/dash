"""What the explorer works out itself about a post-quantum spend.

The node gives the witness of an input as a list of items and decodes a script into its pushes
(decodescript), but it does not say which signature scheme a leaf uses. The rules are fixed by
consensus (src/pqsig/pqsig.h and VerifyPQ... in src/script/interpreter.cpp of the node):

- the last witness item is the control block: one byte (leaf version with the lowest bit set)
  and 32 bytes per step of the path to the root;
- the item before it is the leaf script;
- everything before that are the leaf script's inputs, the signatures;
- the first byte of a public key in a leaf names its scheme.

Nothing else is derived here.
"""

# first byte of the key -> (name, length of the key with that byte, in bytes)
KEY_TYPES = {
    0x01: ("SHRINCS", 49),
    0x02: ("secp256k1", 33),
    0x03: ("secp256k1", 33),
    0x10: ("SLH-DSA-SHA2-128s", 33),
    0x20: ("ML-DSA-44", 1313),
}
CONTROL_NODE = 32


def compact_size_len(n):
    return 1 if n < 253 else 3 if n <= 0xFFFF else 5 if n <= 0xFFFFFFFF else 9


def witness_size(items):
    """Bytes the witness of one input takes in the transaction (items are hex strings)"""
    lengths = [len(item) // 2 for item in items]
    return compact_size_len(len(lengths)) + sum(compact_size_len(n) + n for n in lengths)


def leaf_keys(asm):
    """Key types of the public keys pushed by a leaf script, from its disassembly"""
    keys = []
    for token in asm.split():
        if len(token) < 4 or len(token) % 2 or any(c not in "0123456789abcdef" for c in token):
            continue
        known = KEY_TYPES.get(int(token[:2], 16))
        if known and len(token) // 2 == known[1]:
            keys.append(known[0])
    return keys


def describe_keys(keys):
    """One line for the set of schemes a leaf needs"""
    if not keys:
        return None
    distinct = list(dict.fromkeys(keys))
    if len(distinct) == 1:
        return distinct[0]
    if "secp256k1" in distinct:
        return "Hybrid: " + " + ".join(distinct)
    return " + ".join(distinct)


def split_witness(items):
    """(signature items, leaf script, control block, tree depth, leaf version) of a post-quantum spend, or None"""
    if len(items) < 2:
        return None
    control = items[-1]
    size = len(control) // 2
    if size < 1 or (size - 1) % CONTROL_NODE:
        return None
    first = int(control[:2], 16)
    if not first & 1:
        return None
    return {"inputs": items[:-2], "leaf": items[-2], "control": control,
            "depth": (size - 1) // CONTROL_NODE, "leaf_version": first & 0xFE}


def base_size(size, weight):
    """Size without witnesses. weight = 3 * base + total, as the node computes it."""
    if size is None or weight is None or (weight - size) % 3:
        return None
    return (weight - size) // 3
