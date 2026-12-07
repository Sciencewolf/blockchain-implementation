"""
Blockchain with Proof of Work and ECDSA-signed transactions.

Follows the assignment "Blokklánc és elliptikus görbe alapú kriptográfia":
  - a transaction holds the sender's and the recipient's public key, the
    amount, a unique id and the sender's ECDSA signature (see ecc.py)
  - miners only put transactions with a valid signature and enough funds into
    a block, and add their own reward (coinbase) transaction
  - proof of work: H(B || nonce) < T, the hash compared as an integer
  - mined blocks are broadcast; every node validates them before accepting
  - among competing valid chains the one with the most cumulative work wins

Run:  python main.py
"""

import copy
import hashlib
import json
import secrets
import time

import ecc

DIFFICULTY_BITS = 16                          # T = 2^(256 - 16): ~65 000 hashes per block
TARGET = 1 << (256 - DIFFICULTY_BITS)         # a block hash must be below T
MINING_REWARD = 50
GENESIS_PREV = "0" * 64
GENESIS_TIMESTAMP = 1_700_000_000.0           # fixed, so every node builds the same genesis
MAX_FUTURE = 2 * 60 * 60                      # a block may not be dated more than 2 hours ahead


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(leaves):
    if not leaves:
        return sha256_hex(b"")

    level = [sha256_hex(leaf.encode()) for leaf in leaves]

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [sha256_hex((level[i] + level[i + 1]).encode()) for i in range(0, len(level), 2)]

    return level[0]


# --- Transactions -------------------------------------------------------------

class Transaction:
    """Transfer of `amount` from the owner of `sender_pub` to `recipient_pub`."""

    def __init__(self, sender_pub, recipient_pub, amount, tx_id=None, signature=None):
        self.sender_pub = sender_pub          # None for a coinbase transaction
        self.recipient_pub = recipient_pub
        self.amount = amount
        self.tx_id = tx_id or secrets.token_hex(16)
        self.signature = signature

    @classmethod
    def coinbase(cls, miner_pub, block_index):
        return cls(None, miner_pub, MINING_REWARD, tx_id=f"coinbase-{block_index}")

    @property
    def is_coinbase(self):
        return self.sender_pub is None

    def payload(self):
        """The unsigned content; this is what the signature covers."""
        return json.dumps(
            {
                "sender_pub": self.sender_pub,
                "recipient_pub": self.recipient_pub,
                "amount": self.amount,
                "tx_id": self.tx_id,
            },
            sort_keys=True,
        ).encode()

    def hash(self):
        return sha256_hex(self.payload() + (self.signature or "").encode())

    def sign(self, private_key):
        self.signature = ecc.sig_to_hex(ecc.sign(private_key, self.payload()))

    def has_valid_signature(self):
        try:
            Q = ecc.key_from_hex(self.sender_pub)
            signature = ecc.sig_from_hex(self.signature)
        except ValueError:
            return False

        return ecc.verify(Q, self.payload(), signature)

    def __repr__(self):
        sender = "COINBASE" if self.is_coinbase else short(self.sender_pub)
        return f"{sender} -> {short(self.recipient_pub)} : {self.amount}"


class Wallet:
    def __init__(self, name):
        self.name = name
        self.private_key, Q = ecc.generate_keys()
        self.public_key = ecc.key_to_hex(Q)

    def pay(self, recipient, amount):
        tx = Transaction(self.public_key, recipient.public_key, amount)
        tx.sign(self.private_key)
        return tx


class Ledger:
    """Balances and already used transaction ids, rebuilt from the chain."""

    def __init__(self):
        self.balances = {}
        self.seen = set()

    def copy(self):
        other = Ledger()
        other.balances = dict(self.balances)
        other.seen = set(self.seen)
        return other

    def balance(self, public_key):
        return self.balances.get(public_key, 0)

    def check_transaction(self, tx):
        """Raise ValueError if `tx` (not a coinbase) may not be spent now."""
        if tx.is_coinbase:
            raise ValueError("coinbase transactions are created by miners only")

        if not (isinstance(tx.amount, int) and tx.amount > 0):
            raise ValueError("invalid amount")

        try:
            ecc.key_from_hex(tx.recipient_pub)
        except ValueError:
            raise ValueError("invalid recipient public key")

        if not tx.has_valid_signature():
            raise ValueError("invalid signature")

        if tx.tx_id in self.seen:
            raise ValueError("transaction id already used (replay)")

        if self.balance(tx.sender_pub) < tx.amount:
            raise ValueError(
                f"insufficient funds (balance {self.balance(tx.sender_pub)}, amount {tx.amount})"
            )

    def apply(self, tx):
        if not tx.is_coinbase:
            self.balances[tx.sender_pub] = self.balance(tx.sender_pub) - tx.amount
        self.balances[tx.recipient_pub] = self.balance(tx.recipient_pub) + tx.amount
        self.seen.add(tx.tx_id)


# --- Blocks -------------------------------------------------------------------

class Block:
    def __init__(self, index, previous_hash, transactions, timestamp=None, target=TARGET):
        self.index = index
        self.previous_hash = previous_hash
        self.transactions = list(transactions)
        self.timestamp = timestamp if timestamp is not None else time.time()
        self.target = target
        self.merkle_root = merkle_root([tx.hash() for tx in self.transactions])
        self.nonce = 0
        self.hash = self.compute_hash()

    def header_without_nonce(self):
        """B: the block header without the nonce, as deterministic bytes."""
        return json.dumps(
            {
                "index": self.index,
                "previous_hash": self.previous_hash,
                "merkle_root": self.merkle_root,
                "timestamp": self.timestamp,
                "target": self.target,
            },
            sort_keys=True,
        ).encode()

    def compute_hash(self):
        """H(B || nonce), the nonce as 8 big-endian bytes."""
        return sha256_hex(self.header_without_nonce() + self.nonce.to_bytes(8, "big"))

    def meets_target(self):
        return int(self.hash, 16) < self.target

    def work(self):
        """Expected number of hashes needed to find a block for this target."""
        return (1 << 256) // (self.target + 1)

    def mine(self):
        """Start with nonce = 0 and increase it by one until H(B || nonce) < T."""
        B = self.header_without_nonce()
        self.nonce = 0
        while True:
            h = hashlib.sha256(B + self.nonce.to_bytes(8, "big")).hexdigest()
            if int(h, 16) < self.target:
                self.hash = h
                return self.nonce + 1           # number of attempts
            self.nonce += 1


class InvalidBlock(Exception):
    pass


def validate_block(block, previous, ledger):
    """
    Check `block` as the successor of `previous` (None for the genesis block)
    and apply its transactions to `ledger`. Raises InvalidBlock on failure.
    """
    if block.hash != block.compute_hash():
        raise InvalidBlock("stored hash does not match its contents")

    if block.target != TARGET:
        raise InvalidBlock("wrong difficulty target")

    if not block.meets_target():
        raise InvalidBlock("proof of work is invalid (hash >= target)")

    if merkle_root([tx.hash() for tx in block.transactions]) != block.merkle_root:
        raise InvalidBlock("transactions do not match the Merkle root")

    if block.timestamp > time.time() + MAX_FUTURE:
        raise InvalidBlock("timestamp is too far in the future")

    if previous is None:
        if block.index != 0 or block.previous_hash != GENESIS_PREV or block.transactions:
            raise InvalidBlock("not a valid genesis block")
        return

    if block.index != previous.index + 1:
        raise InvalidBlock(f"index is {block.index}, expected {previous.index + 1}")

    if block.previous_hash != previous.hash:
        raise InvalidBlock(f"link to block {previous.index} is broken")

    if block.timestamp < previous.timestamp:
        raise InvalidBlock(f"timestamp is earlier than block {previous.index}")

    if not block.transactions or not block.transactions[0].is_coinbase:
        raise InvalidBlock("first transaction must be the coinbase")

    coinbase = block.transactions[0]
    if coinbase.amount != MINING_REWARD:
        raise InvalidBlock(f"coinbase pays {coinbase.amount}, the reward is {MINING_REWARD}")

    if coinbase.tx_id != f"coinbase-{block.index}" or coinbase.tx_id in ledger.seen:
        raise InvalidBlock("invalid coinbase id")

    try:
        ecc.key_from_hex(coinbase.recipient_pub)
    except ValueError:
        raise InvalidBlock("coinbase pays an invalid public key")

    ledger.apply(coinbase)

    for tx in block.transactions[1:]:
        try:
            ledger.check_transaction(tx)
        except ValueError as e:
            raise InvalidBlock(f"transaction {tx.tx_id[:8]}: {e}")
        ledger.apply(tx)


class Blockchain:
    def __init__(self, blocks):
        self.blocks = list(blocks)

    @property
    def tip(self):
        return self.blocks[-1]

    def validate(self):
        """Validate every block from the genesis on; return the resulting Ledger."""
        ledger = Ledger()
        previous = None
        for i, block in enumerate(self.blocks):
            try:
                validate_block(block, previous, ledger)
            except InvalidBlock as e:
                raise InvalidBlock(f"block {i}: {e}")
            previous = block
        return ledger

    def is_valid(self):
        try:
            self.validate()
        except InvalidBlock as e:
            return False, str(e)
        return True, ""

    def total_work(self):
        return sum(block.work() for block in self.blocks)

    def __len__(self):
        return len(self.blocks)


def make_genesis():
    genesis = Block(0, GENESIS_PREV, [], timestamp=GENESIS_TIMESTAMP)
    genesis.mine()
    return genesis


# --- Nodes and network --------------------------------------------------------

class Node:
    def __init__(self, name, genesis):
        self.name = name
        self.chain = Blockchain([copy.deepcopy(genesis)])
        self.ledger = self.chain.validate()
        self.mempool = []

    def _pending_ledger(self):
        ledger = self.ledger.copy()
        for tx in self.mempool:
            ledger.apply(tx)
        return ledger

    def receive_transaction(self, tx):
        try:
            self._pending_ledger().check_transaction(tx)
        except ValueError as e:
            return False, str(e)

        self.mempool.append(tx)
        return True, "added to mempool"

    def mine_block(self, miner_pub):
        """Build a candidate from the coinbase and the valid mempool transactions, then mine it."""
        index = self.chain.tip.index + 1
        transactions = [Transaction.coinbase(miner_pub, index)]
        ledger = self.ledger.copy()
        ledger.apply(transactions[0])

        for tx in self.mempool:
            try:
                ledger.check_transaction(tx)
            except ValueError:
                continue
            ledger.apply(tx)
            transactions.append(tx)

        block = Block(
            index,
            self.chain.tip.hash,
            transactions,
            timestamp=max(time.time(), self.chain.tip.timestamp),
        )
        attempts = block.mine()
        return block, attempts

    def receive_block(self, block):
        ledger = self.ledger.copy()
        try:
            validate_block(block, self.chain.tip, ledger)
        except InvalidBlock as e:
            return False, str(e)

        self.chain.blocks.append(block)
        self.ledger = ledger
        included = {tx.tx_id for tx in block.transactions}
        self.mempool = [tx for tx in self.mempool if tx.tx_id not in included]
        return True, f"block {block.index} added"

    def receive_chain(self, blocks):
        """Switch to `blocks` if it is valid and has more cumulative work."""
        candidate = Blockchain(blocks)
        try:
            ledger = candidate.validate()
        except InvalidBlock as e:
            return False, f"invalid chain: {e}"

        if candidate.total_work() <= self.chain.total_work():
            return False, "chain does not have more cumulative work"

        # transactions of the abandoned blocks go back to the mempool if still valid
        in_new_chain = {tx.tx_id for block in candidate.blocks for tx in block.transactions}
        orphaned = [
            tx
            for block in self.chain.blocks
            for tx in block.transactions
            if not tx.is_coinbase and tx.tx_id not in in_new_chain
        ]
        old_mempool = orphaned + self.mempool

        self.chain = candidate
        self.ledger = ledger
        self.mempool = []
        for tx in old_mempool:
            self.receive_transaction(tx)

        return True, f"switched to the chain with more work ({len(candidate)} blocks)"


class Network:
    """Every message is delivered as a copy, as if it had gone over the wire."""

    def __init__(self, names):
        genesis = make_genesis()
        self.nodes = [Node(name, genesis) for name in names]

    def broadcast_transaction(self, tx):
        return [(node.name, node.receive_transaction(copy.deepcopy(tx))) for node in self.nodes]

    def broadcast_block(self, block):
        return [(node.name, node.receive_block(copy.deepcopy(block))) for node in self.nodes]

    def broadcast_chain(self, blocks):
        return [(node.name, node.receive_chain(copy.deepcopy(blocks))) for node in self.nodes]


# --- Demo ---------------------------------------------------------------------

def short(public_key):
    return public_key[:10] + "..." if public_key else "-"


def section(title):
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def report(results):
    for name, (ok, reason) in results:
        print(f"    {name:<8}: {'ACCEPTED' if ok else 'REJECTED'} - {reason}")


def print_balances(node, wallets):
    print(f"  Balances according to {node.name}:")
    for w in wallets:
        print(f"    {w.name:<8} {node.ledger.balance(w.public_key):>4}")


def print_block(block):
    print(f"  Block {block.index}")
    print(f"    previous hash : {block.previous_hash}")
    print(f"    merkle root   : {block.merkle_root}")
    print(f"    nonce         : {block.nonce}")
    print(f"    hash          : {block.hash}")
    for tx in block.transactions:
        print(f"    tx            : {tx}")


def mine_and_broadcast(network, node, miner):
    block, attempts = node.mine_block(miner.public_key)
    print(f"  {node.name} mined block {block.index} for {miner.name} after {attempts} attempts")
    print(f"    hash   : {block.hash}")
    print(f"    target : {block.target:064x}")
    report(network.broadcast_block(block))
    return block


def forge_block(node, transactions):
    """A properly mined block on top of `node`'s chain, with arbitrary content."""
    tip = node.chain.tip
    block = Block(tip.index + 1, tip.hash, transactions, timestamp=max(time.time(), tip.timestamp))
    block.mine()
    return block


def main():
    section(f"1. Wallets and nodes (P-256 keys, target T = 2^{256 - DIFFICULTY_BITS})")
    alice, bob, carol, dave, mallory = (Wallet(n) for n in ("Alice", "Bob", "Carol", "Dave", "Mallory"))
    wallets = [alice, bob, carol, dave, mallory]
    for w in wallets:
        print(f"  {w.name:<8} public key {short(w.public_key)}")

    network = Network(["Node-1", "Node-2", "Node-3"])
    node1, node2, node3 = network.nodes
    print(f"  3 nodes, genesis block {network.nodes[0].chain.tip.hash[:16]}...")

    section("2. Mining: Node-1 mines block 1, the reward goes to Alice")
    mine_and_broadcast(network, node1, alice)
    print_balances(node1, wallets)

    section("3. Transactions are signed and checked by every node")
    tx = alice.pay(carol, 20)
    print("  Alice pays Carol 20, signed with Alice's private key:")
    report(network.broadcast_transaction(tx))

    print("  Same signature, amount changed to 2000:")
    tampered = copy.deepcopy(tx)
    tampered.amount = 2000
    report(network.broadcast_transaction(tampered))

    print("  Mallory signs a payment from Alice's key with her own key:")
    forged = Transaction(alice.public_key, mallory.public_key, 30)
    forged.sign(mallory.private_key)
    report(network.broadcast_transaction(forged))

    print("  Bob pays Dave 100, but Bob has no coins:")
    report(network.broadcast_transaction(bob.pay(dave, 100)))

    print("  Alice's transaction sent again (replay):")
    report(network.broadcast_transaction(tx))

    section("4. Node-2 mines block 2 for Bob, including Alice's payment")
    mine_and_broadcast(network, node2, bob)
    print_balances(node2, wallets)

    section("5. Invalid blocks are rejected by every node")
    candidate, _ = node3.mine_block(mallory.public_key)
    bad_pow = copy.deepcopy(candidate)
    while True:
        bad_pow.nonce += 1
        bad_pow.hash = bad_pow.compute_hash()
        if not bad_pow.meets_target():
            break
    print("  Nonce changed, hash no longer below the target:")
    report(network.broadcast_block(bad_pow))

    print("  Mallory pays herself a 1000 coin reward:")
    greedy = Transaction(None, mallory.public_key, 1000, tx_id=f"coinbase-{node3.chain.tip.index + 1}")
    report(network.broadcast_block(forge_block(node3, [greedy])))

    print("  Block containing Mallory's forged payment from Alice:")
    coinbase = Transaction.coinbase(mallory.public_key, node3.chain.tip.index + 1)
    report(network.broadcast_block(forge_block(node3, [coinbase, forged])))

    print("  Block in which Carol spends more than she has:")
    report(network.broadcast_block(forge_block(node3, [coinbase, carol.pay(dave, 500)])))

    section("6. Integrity: rewriting history breaks the chain")
    history = Blockchain(copy.deepcopy(node1.chain.blocks))
    for block in history.blocks:
        print_block(block)
    print(f"\n  Copy of the chain is valid : {history.is_valid()}")

    b2 = history.blocks[2]
    b2.transactions[1].amount = 2
    print("\n  Amount of Alice's payment in block 2 changed to 2:")
    print(f"    {history.is_valid()}")

    b2.merkle_root = merkle_root([t.hash() for t in b2.transactions])
    b2.mine()
    print("  ...and the Merkle root recomputed, block 2 re-mined:")
    print(f"    {history.is_valid()}")

    b1 = history.blocks[1]
    b1.transactions[0].recipient_pub = mallory.public_key
    b1.merkle_root = merkle_root([t.hash() for t in b1.transactions])
    b1.mine()
    print("  Block 1's reward redirected to Mallory, block 1 re-mined:")
    print(f"    {history.is_valid()}")
    print("  Every later block would have to be re-mined to hide a change.")

    section("7. Competing chains: the one with the most cumulative work wins")
    private = Node("Dave's", network.nodes[0].chain.blocks[0])
    private.receive_chain(copy.deepcopy(node1.chain.blocks[:2]))
    print("  Dave secretly mines on top of block 1 (he never saw block 2)")
    block, _ = private.mine_block(dave.public_key)
    private.receive_block(block)
    print(f"  Fork of {len(private.chain)} blocks vs. main chain of {len(node1.chain)} blocks:")
    report(network.broadcast_chain(private.chain.blocks))

    block, _ = private.mine_block(dave.public_key)
    private.receive_block(block)
    print(f"  Fork of {len(private.chain)} blocks vs. main chain of {len(node1.chain)} blocks:")
    report(network.broadcast_chain(private.chain.blocks))
    print(f"  Alice's payment was in the abandoned block 2; it is back in the mempool: "
          f"{len(node1.mempool)} transaction(s)")
    print_balances(node1, wallets)

    print("\n  Node-3 mines the next block, Alice's payment is confirmed again:")
    mine_and_broadcast(network, node3, carol)
    print_balances(node1, wallets)

    section("8. Final state")
    for node in network.nodes:
        valid, _ = node.chain.is_valid()
        print(f"  {node.name}: {len(node.chain)} blocks, tip {node.chain.tip.hash[:16]}..., valid: {valid}")


if __name__ == "__main__":
    main()
