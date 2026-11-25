# DMLS Commit cost and the group-size ceiling

Status: **analysis**. This records where a membership Commit's cost comes from,
what was measured, and the one design question that bounds group size today. It
does not change the wire format. The current API contract and tree-transport
open question are in
[`dmls-wasm-api.md`](dmls-wasm-api.md#22-ratchet-tree-transport-and-commit-size).

Measured figures come from `cygnus-dmls/benches/scale.rs` on one machine with
the optimized bench profile. Bounds marked "derived" are read from the code.

## What a Commit carries

`CommitContent` (`cygnus-dmls/src/content.rs:376-397`) has five size-bearing
fields. The engine's own Commits carry no standalone `proposals`, so the table
scopes them out; any that are present count against the same 60,000-byte cap.

| Field        | Contents                                 | Bytes                                     |
| ------------ | ---------------------------------------- | ----------------------------------------- |
| `commit`     | TLS-serialized MLS Commit and UpdatePath | O(log n), O(n) on a heavily blanked tree  |
| `group_info` | `GroupInfo` **with the ratchet tree**    | O(n)                                      |
| `proposals`  | standalone proposals (none from engine)  | sum of their lengths                      |
| `plan`       | merge-plan audit record                  | O(adds + removes + required self-updates) |
| `resolves`   | one reference per superseded extremity   | O(f)                                      |

`group_info` dominates. In the blanked-tree measurement it is 12,792 bytes for 49
surviving members, about 350 bytes per member after base64. The whole event is
larger per member (56,165 bytes at n=96, about 585 per member).

## Why a Commit is O(n): framing, not TreeKEM

Every Commit exports `GroupInfo` with the tree included
(`cygnus-dmls/src/engine.rs:680` for built Commits, `:905` for external
commits), and parsing rejects an empty `group_info`
(`cygnus-dmls/src/content.rs:432`, `:759`). This is a Cygnus transport choice.

Plain MLS/TreeKEM updates the ratchet tree locally from each Commit and puts
only the UpdatePath on the wire. The tree reaches a new member through the
Welcome.

Do not confuse this with
`MlsGroupCreateConfig::use_ratchet_tree_extension(true)`
(`cygnus-dmls/src/engine.rs:267`, `:311`, `:879`), which configures **Welcomes**
and group creation. A Welcome carrying the tree is ordinary MLS.

The 60,000-byte cap (`MAX_CONTENT_BYTES`, `cygnus-dmls/src/content.rs:32`)
exists because federation caps a whole PDU at 64 KiB and the envelope needs the
rest. Because every Commit carries the tree, that cap is what bounds group size.

## Measured

Run:

```text
DMLS_SCALE_N=96 DMLS_SCALE_K=8 DMLS_SCALE_M=4 \
  cargo bench -p cygnus-dmls --bench scale
```

Setup adds members in 32-member chunks, because one `AddAll` of a large group
already exceeds the content cap.

| n=96, k=8, m=4                          |                            |
| --------------------------------------- | -------------------------- |
| last Add Commit                         | 56,165 bytes               |
| exported state                          | 0.30 MiB                   |
| fork one held branch                    | 0.6 ms                     |
| one Commit removing 8                   | 4.7 ms                     |
| 8 separate Remove Commits               | 39.9 ms total, 5.0 ms each |
| 4 concurrent Removes (distinct senders) | 47.1 ms, including 4 joins |
| `plan_merge` over 4 tips                | 0.8 ms                     |

| n=112, k=8, m=4           |                            |
| ------------------------- | -------------------------- |
| last Add Commit           | 57,473 bytes               |
| exported state            | 0.46 MiB                   |
| fork one held branch      | 0.8 ms                     |
| one Commit removing 8     | 5.6 ms                     |
| 8 separate Remove Commits | 43.2 ms total, 5.4 ms each |
| 4 concurrent Removes      | 55.9 ms                    |
| `plan_merge` over 4 tips  | 1.0 ms                     |

Batching is worth roughly a factor of k: it collapses k epochs and k provider
forks into one Commit.

## Derived bounds

Let `n` be the group size, `k` the number removed, `m` the concurrent removers,
`f` the held extremities, `r` removals per branch, and `S` the provider snapshot
size.

| Operation             | Time                                            | Space                 |
| --------------------- | ----------------------------------------------- | --------------------- |
| One Remove            | O(S + n·k + path); `k=1` gives O(S + n)         | one new branch, O(S)  |
| k separate Removes    | O(k·(S + n)) overall, k epochs                  | O(min(history, 16)·S) |
| k batched Removes     | O(n·k) in `leaves_of`, one epoch                | one new branch, O(S)  |
| m concurrent Removers | O(m·n) build, then O(f·n + f²·r·log n) planning | O(f·S), f ≤ 8         |
| `fork()`              | O(S)                                            | O(S)                  |

Three implementation details drive those terms:

- Every Commit forks the base branch through a snapshot and reload
  (`apply_with`, `cygnus-dmls/src/registry.rs:433`), so there is an O(S) term
  before any MLS work.
- `BranchMeta::after_local_commit` walks every member, adding O(n) per Commit
  (`cygnus-dmls/src/branch_meta.rs:94-135`).
- `leaves_of` scans all members for each target, so resolving k targets is
  O(n·k) (`cygnus-dmls/src/engine.rs:732`).

`plan_merge` also decodes every held branch's metadata before planning, an
O(f·n) prefix (`cygnus-dmls/src/engine.rs:1502`).

Retention is bounded by `MAX_RETAINED_STATES = 16` and
`MAX_HELD_EXTREMITIES = 8` (`cygnus-dmls/src/registry.rs:21`, `:28`).

## Network

The crate can establish serialized bytes per Commit. Actual delivery and
downloads depend on the Matrix integration and federation policy. If an
integration delivers each Commit once to each of n group members, the following
conditional aggregate applies:

| Operation                       | Per member                                                           | Group total       |
| ------------------------------- | -------------------------------------------------------------------- | ----------------- |
| One Remove                      | O(n), one Commit                                                     | O(n²)             |
| k separate Removes              | O(k·n)                                                               | O(k·n²)           |
| k batched Removes               | O(n)                                                                 | O(n²)             |
| m concurrent Removes plus merge | O((m+1)·n)                                                           | O((m+1)·n²)       |
| Add k                           | O(n) Commit fan-out; the k added recipients also get an O(n) Welcome | O(n²) plus O(k·n) |

At n=112 the measured Commit is 57,473 bytes. Delivering that content once to
each of n members would total roughly 6.4 MB; this is arithmetic from the
measured event size, not a measured Matrix fan-out.

## Welcome delivery

`dmlsCommit` returns one `welcome` blob plus a `recipients` list
(`cygnus-dmls/src/api.rs:405-419`). `dmlsWelcomeContent` builds one content per
recipient, embedding the same Welcome bytes and substituting that recipient's
`key_package_id` (`cygnus-dmls/src/api.rs:449-465`). Each added recipient gets
Welcome content; existing group members receive the Commit, not a Welcome.

So OpenMLS produces one Welcome for the batch, and Cygnus sends that same O(n)
message to each of the k recipients: O(k·n) total, O(n) per recipient, and O(n²)
for a subgroup of n. Welcomes are subject to the same content cap, which is why
large groups must be built in chunks.

## The ceiling

n=112 builds with a 57,473-byte Commit; n=120 fails with
`content exceeds 60000 bytes`. That is an observed limit for this framing, not a
fixed member count: it moves with member record sizes, the plan, and the number
of resolved extremities.

## Open question: how external joins get the tree

`dmlsExternalCommit` consumes `GroupInfo` from the content of the event that
produced the target extremity. If Commits stop carrying the tree, that path and
rejoin need another source. The options are:

1. Keep the tree in every Commit. Simple, but O(n) per event and the ceiling
   above stays.
2. Reference a tree by digest and supply it out of band, or fetch it from a
   designated epoch event. Commits drop to UpdatePath size, O(log n), and the
   ceiling lifts.
3. Carry the tree only in the events that create a new joiner-visible state.

This is a protocol decision, not a one-line change. It should be settled before
removing `with_tree = true` from the per-Commit `GroupInfo`.

## What would change these numbers

- Removing the tree from per-Commit `GroupInfo`: one Remove becomes O(log n)
  bytes, and the 60,000-byte ceiling stops bounding membership.
- Measuring a heavily blanked tree: now measured above; the UpdatePath reaches a
  few kilobytes but still does not dominate `group_info`.
- Replacing the per-Commit provider snapshot fork: removes the O(S) floor from
  every Commit.

## Blanked-tree measurement

The scale bench builds a sparse tree by removing the even-indexed members above
leaf 0, then measures a further Remove and reports the TLS Commit bytes
separately from the `group_info` bytes. Run with:

```text
DMLS_SCALE_N=96 cargo bench -p cygnus-dmls --bench scale
```

|                        | n=96, 49 survivors | n=112, 57 survivors |
| ---------------------- | ------------------ | ------------------- |
| blanking Commit        | 4.6 ms             | 4.7 ms              |
| Remove on blanked tree | 2.9 ms             | 3.1 ms              |
| event JSON             | 23,566 bytes       | 27,148 bytes        |
| MLS Commit/UpdatePath  | 4,532 bytes        | 5,188 bytes         |
| `group_info`           | 12,792 bytes       | 14,822 bytes        |

Blanking half the leaves raises the UpdatePath to a few kilobytes in this
pattern. It is an observation, not a bound on the worst possible resolution.
`group_info` is still about three times larger, and the total event is smaller
than a full-tree Commit because half the members are gone. The ranking of terms
does not change: the embedded tree remains the dominant cost, so removing it is
still the lever.

The times are not a like-for-like comparison with the full-tree rows above,
because the blanked group has fewer live members; the size split is the
measurement that matters here.

A repeat at `n=96` measured 6.7 ms to create the blanked tree and 3.1 ms for the
further Remove, with the same event, Commit, and `group_info` sizes. Treat the
timings as run-dependent observations.
