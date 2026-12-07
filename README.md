# Blockchain with Proof of Work and ECDSA

A small blockchain written from scratch in Python, following the assignment
*Blokklánc és elliptikus görbe alapú kriptográfia*. There are no cryptographic
libraries: the elliptic curve arithmetic and ECDSA are implemented in `ecc.py`,
the blockchain, proof of work and nodes in `main.py`.

- Curve: **NIST P-256** (secp256r1), signatures: **ECDSA**
- Hash function: **SHA-256**
- Consensus: **Proof of Work**, `H(B || nonce) < T`

---

## Requirements

Python 3.8 or newer (the modular inverse uses `pow(x, -1, m)`). Nothing to
install, only the standard library is used.

---

## Running it

```
python main.py
```

The demo takes about a second and walks through eight stages:

1. Five wallets (Alice, Bob, Carol, Dave, Mallory) and three nodes are created.
2. Node-1 mines block 1; the coinbase reward of 50 goes to Alice.
3. Transactions are broadcast. Alice's signed payment is accepted; a tampered
   amount, a forged signature, an overspend and a replay are rejected.
4. Node-2 mines block 2 with Bob's reward and Alice's payment.
5. Invalid blocks are broadcast and rejected by every node: bad proof of work,
   a 1000 coin reward, a forged transaction, an overspend.
6. A copy of the chain is tampered with to show the integrity check failing.
7. Dave mines a secret fork. With equal work it is rejected, with more work all
   nodes switch to it; Alice's payment from the abandoned block goes back to
   the mempool.
8. Final state: all nodes agree on the same valid chain.

---

## Files

| File | Contents |
| --- | --- |
| `ecc.py` | curve parameters and check, `on_curve`, `point_add`, `point_double`, `scalar_mul`, key generation, ECDSA `sign` / `verify` |
| `main.py` | `Transaction`, `Wallet`, `Ledger`, `Block`, `validate_block`, `Blockchain`, `Node`, `Network`, demo |

---

## How it works

### Elliptic curve (`ecc.py`)

The curve is `y^2 = x^3 + ax + b (mod p)` with the P-256 parameters. At import
`check_curve_parameters()` verifies `p > 3`, `4a^3 + 27b^2 != 0 (mod p)` and
that G is on the curve. The point at infinity O is `None`.

- `on_curve(P)` evaluates the curve equation with the point's coordinates.
- `point_add(P, Q)` uses `lam = (y2 - y1)(x2 - x1)^-1`, and handles
  `P + O = P`, `O + Q = Q`, `P + (-P) = O`; for `P = Q` it calls
  `point_double`.
- `point_double(P)` uses `lam = (3x1^2 + a)(2y1)^-1`; if `y1 = 0`, `2P = O`,
  and `2O = O`.
- `scalar_mul(k, P)` is double-and-add: `R = O, A = P`; while `k > 0`: if `k`
  is odd `R = R + A`; `A = 2A`; `k = k // 2`. So `0P = O`, `1P = P`, `kO = O`.
- Keys: `d` is random in `{1, ..., n-1}` (from `secrets`), `Q = dG`.
- ECDSA signs `SHA-256(message)`; verification recomputes `u1*G + u2*Q`.

### Transactions

A `Transaction` contains:

- the sender's public key (`sender_pub`),
- the recipient's public key (`recipient_pub`),
- the amount and a unique id (`tx_id`),
- the sender's ECDSA signature.

`payload()` is the transaction **without** the signature, serialised as JSON
with sorted keys; this is what is signed and verified. Changing any field
(amount, recipient, id) invalidates the signature.

A coinbase transaction has no sender and no signature. It pays the mining
reward (50) to the miner and its id is `coinbase-<block index>`.

### Validity of a transaction (`Ledger.check_transaction`)

Balances are not stored anywhere: every node rebuilds them by replaying the
chain from the genesis block. A transaction is valid if:

1. the amount is a positive integer,
2. the recipient's public key is a point on the curve,
3. the signature verifies with the sender's public key,
4. its id has not been used before (no replay),
5. the sender's balance covers the amount ("can they spend it").

A node checks this when a transaction arrives (counting the transactions
already waiting in its mempool) and again when it is inside a block.

### Block

Each block contains the index, the previous block's hash, the list of
transactions, the Merkle root of the transactions, the timestamp, the
difficulty target `T` and the nonce.

`B` is the header without the nonce, serialised as JSON with sorted keys, so
every node turns the block into the same bytes. The block hash is

```
H(B || nonce)    with the nonce as 8 big-endian bytes
```

### Proof of Work (`Block.mine`)

1. nonce = 0
2. concatenate B and the nonce
3. compute the SHA-256 hash
4. compare the hash **as an integer** with T
5. if it is not below T, nonce = nonce + 1
6. repeat until a nonce is found

`T = 2^(256 - 16)`, so on average about 65 000 attempts are needed. Checking a
found nonce takes a single hash.

### Mining (`Node.mine_block`)

The miner puts its own coinbase first, then every mempool transaction that is
still valid, builds the block on top of its current tip and mines it. The
block is then broadcast (`Network.broadcast_block`); every node, the miner
included, receives its own copy.

### Block validation (`validate_block`)

A node accepts a block only if all checks pass:

| Check | Error message |
| --- | --- |
| stored hash = H(B ‖ nonce) | stored hash does not match its contents |
| target is the network's target | wrong difficulty target |
| hash < T | proof of work is invalid |
| Merkle root matches the transactions | transactions do not match the Merkle root |
| index = previous index + 1 | index is X, expected Y |
| previous_hash = hash of the previous block | link to block N is broken |
| timestamp not earlier than the previous block, not > 2 h in the future | timestamp ... |
| first transaction is the coinbase, paying exactly 50 | first transaction must be the coinbase / coinbase pays X |
| every other transaction is valid (signature, funds, no replay) | transaction ...: reason |

The genesis block must have index 0, `previous_hash` of 64 zeros and no
transactions. It uses a fixed timestamp so every node builds the same one.

### Chain integrity (`Blockchain.validate`)

Walks the whole chain from the genesis block, runs `validate_block` on every
block against its predecessor and rebuilds the balances. Because every block
contains the hash of the previous one, changing an old block changes its hash
and breaks the link of the next block; the attacker would have to redo the
proof of work for that block and every one after it.

### Competing chains (`Node.receive_chain`)

The work of a block is `2^256 / (T + 1)`, the expected number of hashes it
took. A node switches to a received chain only if it is valid and its total
work is strictly greater than its own. Transactions in blocks that are
abandoned go back to the mempool if they are still valid.

---

## Requirements mapping

| Assignment | Where |
| --- | --- |
| Curve definition, point check | `ecc.check_curve_parameters`, `ecc.on_curve` |
| Point addition, doubling, scalar multiplication | `ecc.point_add`, `ecc.point_double`, `ecc.scalar_mul` |
| Key generation, signature, verification | `ecc.generate_keys`, `ecc.sign`, `ecc.verify` |
| Signature over the unsigned content | `Transaction.payload` |
| Creating and checking transactions | `Wallet.pay`, `Ledger.check_transaction`, `Node.receive_transaction` |
| Building blocks, mining reward | `Node.mine_block`, `Transaction.coinbase` |
| Proof of Work, nonce search, H(B ‖ nonce) < T | `Block.header_without_nonce`, `Block.compute_hash`, `Block.mine` |
| Broadcasting, validating and chaining blocks | `Network.broadcast_block`, `Node.receive_block`, `validate_block` |
| Chain integrity, every previous hash checked | `Blockchain.validate` / `is_valid` |
| Most cumulative work wins | `Block.work`, `Blockchain.total_work`, `Node.receive_chain` |

---

## How to present it

1. **Overview (30 s).** Users have P-256 key pairs. Transactions are signed
   with ECDSA, miners collect valid ones into blocks, find a nonce with
   `H(B || nonce) < T`, and every node validates the block before adding it.
2. **Run** `python main.py` and go through the stages:
   - **Stage 2:** "mined after N attempts" is the nonce search; the hash is
     below the target printed under it. All three nodes accept the block.
   - **Stage 3:** only Alice's real payment is accepted. The tampered amount and
     Mallory's forgery fail the signature check, Bob has no funds, the replay is
     caught by the id.
   - **Stage 4:** balances after block 2: Alice 30, Bob 50, Carol 20.
   - **Stage 5:** each invalid block is rejected by every node with a reason.
   - **Stage 6:** point at each block's `previous hash` equal to the hash above
     it. Then: changing an amount breaks the Merkle root; recomputing it breaks
     the signature; changing block 1 breaks the link from block 2.
   - **Stage 7:** a fork with the same work is rejected, a longer one wins.
   - **Stage 8:** all nodes end with the same valid chain.
3. **Optional live part** in a Python shell:

```python
from main import *
alice, bob = Wallet("Alice"), Wallet("Bob")
net = Network(["N1", "N2"])
mine_and_broadcast(net, net.nodes[0], alice)
tx = alice.pay(bob, 10)
report(net.broadcast_transaction(tx))
tx.amount = 40
report(net.broadcast_transaction(tx))      # invalid signature
```

Likely questions:

- *Why can a miner not give himself 1000 coins?* Every node checks the coinbase
  amount and rejects the block.
- *Why does the signature not cover itself?* It is computed over the unsigned
  content (`payload`); the signature is attached afterwards.
- *Why must the serialisation be deterministic?* Every node has to compute the
  same `H(B || nonce)` from the same block, otherwise they would disagree.
- *What if two miners find a block at the same time?* Both chains are valid;
  nodes keep their own until one side becomes longer (more work), then all
  switch to it. Stage 7 shows this.
- *Why P-256 and not secp256k1?* Both are short Weierstrass curves; only the
  parameters differ, so the same code works with secp256k1's constants.

Not covered: real networking (nodes are objects in one process), fees,
difficulty adjustment, and persistence.

---

## References

- Assignment: *Blokklánc és elliptikus görbe alapú kriptográfia*
- FIPS 186-4, *Digital Signature Standard*, NIST
- S. Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System* (2008)
- R. Merkle, *A Digital Signature Based on a Conventional Encryption Function* (1987)
