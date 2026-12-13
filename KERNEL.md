# Two Bitcoin nonces per ARM SHA2 loop

This implementation reuses the fixed parts of the 80-byte Bitcoin header. The optimization changes the amount of work done per attempt. Each distinct header still has the same chance of meeting the network target.

## The first SHA-256 pass

The [C wrapper](sha256d.c) hashes the first 64 bytes once per batch. The remaining block starts with three fixed big-endian words `a,b,c` and the byte-swapped nonce `N`. It ends with padding `P = 0x80000000`, ten zero words and the bit length `L = 640`. The round state after four rounds is computed with nonce zero. Adding the nonce to A and E then produces the exact state for each lane.

Let `s0,s1` be the small sigma functions in the SHA-256 message schedule. Using unsigned 32-bit arithmetic, the first four expanded words are

```text
U = W16 = a + s0(b)
V = W17 = b + s0(c) + s1(L)
    W18 = c + s1(U) + s0(N)
    W19 = N + s0(P) + s1(V)
```

A single ARM `SHA256SU0` instruction on `[x,y,z,N]` and `[t,...]` gives these four words if we prepare the following constants once for the batch.

```text
z = c + s1(U)
y = V - s0(z)
x = U - s0(y)
t = inverse_s0(s0(P) + s1(V))
```

Only the small linear map `s0` is inverted. Its 32 inverse columns are checked by applying `s0` to each and comparing the result to the corresponding basis bit. This step uses no information about the eventual digest.

## Two instruction schedules

The [assembly](scan2.S) is built twice. On the A7Z Linux image CPUs 0–5 are Cortex-A55. They benefit from staggering the two streams of instructions. CPUs 6–7 are Cortex-A76 and use an additional precomputation for W28–31. Both versions use identical targets and produce the same results.

On the A76, pre-applying SU0 to W12–15 produces `[0,0,s0(L),L+s0(U)]`. The earlier SU1 for W20–23 reads the last three lanes of that vector. Subtracting `s0(L)` and `s0(U)` from the schedule inputs for W5 and W6 cancels those offsets. The actual SHA rounds consume the original padding plus their round constants.

When the target's most significant word is zero, the outer hash tests that word against the negated SHA-256 initial value before feed-forward. Other targets use an unsigned comparison with byte reversal. Every possible match goes back to C for the full 256-bit comparison. Python independently rehashes each returned nonce with `hashlib`. The pair counter is 64-bit, and a padded lane past the end of an odd range is never submitted.

## Measurements on one Cubie A7Z

The comparison used the original library from revision `fc947c0` and the new build on the same board. Each pinned thread scanned 32,760 distinct nonces at difficulty 1 per sample. Both builds received identical inputs in randomized order with a short warm-up. A per-thread Linux hardware counter measured user-space CPU cycles. All timed scans ran to completion. The live service was running concurrently.

| A55 CPU | Original cycles/hash | New cycles/hash |
| --- | ---: | ---: |
| 0 | 199.339 | 191.898 |
| 1 | 199.326 | 191.864 |
| 2 | 199.294 | 191.831 |
| 3 | 199.338 | 191.842 |
| 4 | 199.274 | 191.859 |
| 5 | 199.285 | 191.839 |

Each row shows the median of 17 samples per build. Across all 102 samples per build the medians were 199.307 and 191.856 cycles/hash. At a fixed clock this is **3.88% more attempts per CPU cycle**. A separate 25-round comparison on CPU 6 measured 121.047 cycles/hash with the basic precomputation and 120.040 with the extra precomputation. On CPU 0 the extra precomputation was slightly slower, so the service uses the simpler A55 path. Clock scaling, heat, scheduling and pool delays affect live hashes per second.

## Verification

Run `make test` on a board with access to both clusters. [The pair tests](test_pair.py) use a narrow range around the published nonce of [Bitcoin block 980023](https://mempool.space/block/0000000000000000000148ad3f0ad40487772c2547d826fd10e7ff8e55e85530), exact target ties, odd tails, byte carries and randomized prefixes. The historical nonce is a regression fixture.

[The Stratum tests](test_candidates.py) cover job ID reuse, stale work, a full pending queue, disconnects, and acknowledgement handling. If a live result meets the target in the job's nBits, the miner logs its header and hash locally, reserves submission capacity, and reports what the pool acknowledged. A pool acknowledgement alone cannot confirm a block. Independent broadcast would require the complete block, including its transactions.
