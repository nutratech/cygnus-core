# MSC00FC: Portable user accounts and server identities as Merkle roots

Room version 12 made room IDs independent of server names
([MSC4291](https://github.com/matrix-org/matrix-spec-proposals/pull/4291)). This proposal does the same for the
principals inside a room. In a new room version (codenamed **Cygnus**), every server and every user is identified by the
hash of the first link of an append-only, pre-rotated key chain, and the current tip of each chain is held as room
state. Server names and user IDs stay exactly as they are everywhere outside the room's internal representation.

Four problems motivate it:

1. **Domain reuse.** Whoever controls a domain controls every identity under it, including identities created by a
   previous owner. A new owner of a lapsed domain is indistinguishable, in every room, from the deployment that used to
   live there.
2. **Event signatures depend on notaries.** Checking an event's signature means fetching the origin's key from the
   origin or a notary, outside the DAG, with validity tied to wall-clock windows. Rooms keep needing keys of servers
   that no longer exist.
3. **Accounts cannot move.** A user cannot change homeserver and keep their memberships, power levels, or cross-signing
   identity. When a server shuts down, its users start over.
4. **Rotation has no in-DAG meaning.** A server can publish a new key, but a room records nothing about which key was
   authoritative where, and a thief holding the current key is exactly as authoritative as the operator.

The design in one paragraph: each principal is a chain of links, and only a rotation key committed to in advance can add
a link. Online keys sign events and never links. Each room holds the current link of every principal in it as an epoch
state event, and every event cites the epoch events it relies on in `auth_events`, so signatures verify against the DAG
alone. A user's custodian and a non-escrowed device key both sign ordinary user-authored events. The device key is
certified under the user's cross-signing master key, which the user chain commits to. Epoch events and burns keep their
chain-based/server signing rules. Epoch events resolve in a new pass that runs before power events and depends only on
each event's own auth events.

The link and authorization rules are exercised by two reference models: `pid_ref.py` covers links, burns, Pass 0,
name-binding transitions and pure §8 ingress decisions; `pid_pdu.py` covers PDUs and event authorization. Appendices A
and C are generated from them, and Appendix B lists the scenarios they check. Live federation lookup, DNS/TLS and
transaction transport remain outside the models; ingress checks operate on validated chain bundles and observed binding
states.

## Proposal

### 1. Terms

<!-- markdownlint-disable MD013 -->

| Term                            | Meaning                                                                                                               |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Principal                       | A server or user, identified by $D_0$, the BLAKE3 digest of its genesis link body.                                    |
| Link $L_h = B_h \parallel T_h$  | Body $B_h$ (what the digest covers) plus trailer $T_h$ (signature material).                                          |
| Tip                             | The highest link of a principal's chain that a given state holds.                                                     |
| Online key                      | Key a server uses to sign events, with its algorithm `online_alg` (§2.7). Never signs a link after genesis.           |
| Rotation key $K_{\text{rot},h}$ | Key that may sign link $h$, and only link $h$. Committed to, with its `sig_alg`, by link $h-1$; revealed by link $h$. |
| Consumed key                    | A rotation key whose link has been published. It can still sign; the protocol must not let that matter.               |
| Custodian                       | The server that signs a user's events. Exactly one per user link.                                                     |
| Epoch event                     | `m.room.server_epoch` or `m.room.user_epoch`. Holds a principal's tip, or a proof that its chain forked.              |
| Burn                            | An epoch event proving that a rotation key signed two different links at the same height.                             |

<!-- markdownlint-enable MD013 -->

### 2. Links

#### 2.1 Body

All integers are big-endian. The digest of a link is $D_h = \text{BLAKE3}(B_h)$; it never covers the trailer, so
signature encoding cannot change an identity.

In `next_commit`, $a_{h+1}$ is the one-byte `sig_alg` (§2.7) of the next rotation key. For $h > 0$, the body does not
carry the algorithm of the rotation key that signs the link; the trailer does (§2.4), and the previous link's commitment
authenticates it. A user genesis has no signature, so its body carries no algorithm byte at all. A server link's
`online_alg` is different: it names the online key that signs events, and at genesis that key signs the proof of
possession, so `online_alg` is the algorithm of that signature. It is never the algorithm of a rotation key. $D_h$
therefore does not cover the algorithm of the key that signs link $h$; the parent's commitment and the trailer signature
authenticate it.

<!-- markdownlint-disable MD013 -->

| Offset | Field         | Size | Rule                                                                                                                  |
| ------ | ------------- | ---- | --------------------------------------------------------------------------------------------------------------------- |
| 0      | `version`     | 1    | `0x01`                                                                                                                |
| 1      | `kind`        | 1    | `0x01` server, `0x02` user                                                                                            |
| 2      | `root`        | 32   | Zero at $h = 0$; $D_0$ otherwise                                                                                      |
| 34     | `height`      | 8    | `0` at genesis; parent height + 1                                                                                     |
| 42     | `prev`        | 32   | Zero at $h = 0$; $D_{h-1}$ otherwise                                                                                  |
| 74     | `next_commit` | 32   | $C_h = \text{BLAKE3}(\texttt{"matrix-cygnus-rot-v1\textbackslash 0"} \parallel a_{h+1} \parallel K_{\text{rot},h+1})$ |
| 106    | payload       | var  | §2.2 or §2.3                                                                                                          |

<!-- markdownlint-enable MD013 -->

#### 2.2 Server payload

<!-- markdownlint-disable MD013 -->

| Offset      | Field         | Size       | Rule                                                                                                                                                                                     |
| ----------- | ------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 106         | `online_alg`  | 1          | Registered algorithm (§2.7) for `online_key`                                                                                                                                             |
| 107         | `online_key`  | `L_k`      | Public key for signing events at this height, `L_k` bytes as fixed by `online_alg`                                                                                                       |
| 107 + `L_k` | `name_len`    | 2          | 1–255                                                                                                                                                                                    |
| 109 + `L_k` | `server_name` | `name_len` | The server name as used in user IDs today: lowercase ASCII, IDNs as A-labels, optional port. This is the name, not the delegated federation endpoint; server discovery applies as usual. |

<!-- markdownlint-enable MD013 -->

#### 2.3 User payload

<!-- markdownlint-disable MD013 -->

| Offset     | Field             | Size      | Rule                                                                                  |
| ---------- | ----------------- | --------- | ------------------------------------------------------------------------------------- |
| 106        | `custodian`       | 32        | $D_0$ of the custodian server principal                                               |
| 138        | `msk_flag`        | 1         | `0x00` or `0x01`                                                                      |
| 139        | `master_key`      | 0 or 32   | Present iff `msk_flag` is `0x01`: the user's cross-signing master key, always Ed25519 |
| 139 or 171 | `uid_len`         | 2         | 4–255                                                                                 |
| next       | `display_user_id` | `uid_len` | ASCII `@localpart:server_name`; §8 governs display verification                       |

<!-- markdownlint-enable MD013 -->

The 32-byte sizes here are fixed, not derived from `sig_alg`. `custodian` is a BLAKE3 digest. `master_key` is a Matrix
cross-signing key, which stays Ed25519 and carries no algorithm byte (§2.7, §5.2.1); making it agile would be a format
change to this payload, not a registry entry.

#### 2.4 Trailers

<!-- markdownlint-disable MD013 -->

| Link           | Trailer               | Contents                                                                                                                                                                                                                      |
| -------------- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Server genesis | $L_s$ bytes           | Signature by the body's `online_key` over $\texttt{"matrix-cygnus-link-v1\textbackslash 0"} \parallel B_0$ (proof of possession); $L_s$ is the signature length of `online_alg`                                               |
| User genesis   | none                  | A user genesis is authenticated by its hash. Who may extend it is fixed by `next_commit`.                                                                                                                                     |
| Any $h > 0$    | $1 + L_k + L_s$ bytes | `sig_alg` $a_h$ (1) $\parallel$ $K_{\text{rot},h}$ ($L_k$) $\parallel$ signature by $K_{\text{rot},h}$ ($L_s$) over $\texttt{"matrix-cygnus-link-v1\textbackslash 0"} \parallel B_h \parallel a_h \parallel K_{\text{rot},h}$ |

<!-- markdownlint-enable MD013 -->

A user genesis carries no signature because no key exists that both belongs to the user and outlives every custodian. A
custodian signature would make the chain unverifiable once that server's key is gone. The custodian's consent to hold a
user is expressed where it matters: nothing the user does in a room counts until the custodian signs it (§5.5).

The parser reads `sig_alg` first and rejects any value outside the registry (§2.7) before it derives a length from it.
Link validity decides room state, so every implementation must accept exactly the same signatures: §2.7 fixes the
verification rule for each registered algorithm.

#### 2.5 `verify_link(L, P)`

$L$ is valid as genesis ($P$ absent) iff its body parses, `root` and `prev` are zero, and its trailer matches §2.4 (for
a server, the proof-of-possession signature verifies).

$L$ is valid as the successor of $P$ iff its body parses, its trailer is `sig_alg ‖ key ‖ signature` with lengths from
the registry (97 bytes for Ed25519), and:

- `kind` equals $P$'s;
- `height` is $P$'s plus one;
- `root` equals $P$'s `root`, or $D(P)$ if $P$ is genesis;
- `prev` equals $D(P)$;
- for a user link, `master_key` is identical to $P$'s `master_key`, including when the field is absent. The link layer
  permits a user chain with no `master_key` (the flag is `0x00`); room version N does not: §5.2.1 and §5.6 require one
  from genesis, and an event whose sender chain lacks it is rejected;
- `sig_alg` is registered, and `BLAKE3(TAG_COMMIT ‖ sig_alg ‖ key)` equals $P$'s `next_commit`, so the revealed key and
  its algorithm both match what $P$ committed to;
- the rotation signature verifies.

A successor server link MAY change `server_name`. That is how a server renames itself (§7): the chain, not the name, is
the identity. Nothing else in the link format ties a successor to the name in its parent.

A sequence of links is a valid slice from $P$ if each link is valid as the successor of the one before it, starting from
$P$.

#### 2.6 Principal identifiers

A server principal is `~` followed by unpadded URL-safe Base64 of $D_0$; a user principal is `@` followed by the same
encoding. Both are 44 characters and contain no `:`, so they cannot collide with legacy user IDs or server names.

In room version N, user principals replace user IDs wherever the room's internal representation names a user. That
covers `sender`, the `state_key` of `m.room.member`, the keys of `users` in `m.room.power_levels`,
`additional_creators`, and `m.mentions.user_ids`. Server principals and, for ordinary user-authored events, the sender's
user principal key the `signatures` object. The user-principal signature is made by a certified device key (§5.2.1).

#### 2.7 Signature algorithms

`sig_alg` is a one-byte identifier from a closed registry that the room version fixes. A value that is not listed is
invalid wherever it appears: there is no negotiation, no private-use range, and no reserved range that a parser might
try to read as a variable-length key.

<!-- markdownlint-disable MD013 -->

| `sig_alg` | Algorithm | Public key | Signature | Verification rule                                                 | Event key ID prefix |
| --------- | --------- | ---------- | --------- | ----------------------------------------------------------------- | ------------------- |
| `0x01`    | Ed25519   | 32 B       | 64 B      | [ZIP-215](https://zips.z.cash/zip-0215), canonical encodings only | `ed25519`           |

<!-- markdownlint-enable MD013 -->

Each algorithm brings its own strict verification rule; ZIP-215 is the Ed25519 rule and nothing more. A future registry
entry MUST state its key and signature lengths, its verification rule, and its event key ID prefix before it is
assigned. Adding or removing an entry takes a new room version, so an existing chain stays valid for the life of its
room version and no policy change can strand a principal.

A chain may change algorithm only by an ordinary rotation: the link at height $h$ commits to $a_{h+1}$, and the link at
$h+1$ reveals a key of that algorithm. The `online_alg` of a server may change in any server link.

This is signature agility, not hash agility. Principal identifiers, digests and commitments stay BLAKE3; a hedge against
BLAKE3 itself would be a separate field or version, and would change every principal identifier. The cross-signing
master key and the device keys of §5.2.1 stay Ed25519 because they are Matrix's existing end-to-end keys, so a
post-quantum rotation or online algorithm gives only partial protection for a user identity (see Security
considerations).

### 3. Custody and portability

A custodian signs ordinary events its users send with its current online key. For a user-authored event to be accepted,
a device key certified under the user's non-escrowed cross-signing master key must also sign the full event envelope.
The device chooses its own DAG placement (§5.2.1), so this prevents invention and post-signature re-anchoring. The
custodian still supplies the device's view and can withhold or stall it. Deactivation can stop future submissions but
cannot author a leave event as the user. Removing a deactivated user from room state therefore needs either a
device-signed leave before deactivation or a moderator kick. A custodian-signed leave is not defined: it would weaken
the rule that every user event carries both signatures, and the same cleanup is available from a moderator. Erasure of
message content does not depend on this: a server can withhold content without sending a redaction as the user.
Auto-joins and profile fan-out that emit user-authored events require a client-held device key; bridges and bots require
their own non-escrowed device keys. Homeservers MUST NOT hold the private device signing key. Custody changes only
through a user link, which only the user's next rotation key can sign. Who holds that key decides how portable the
account is:

<!-- markdownlint-disable MD013 -->

| Rotation key held by       | Move with the old server's cooperation | Move without it | Typical use                                     |
| -------------------------- | -------------------------------------- | --------------- | ----------------------------------------------- |
| The user, from genesis     | Yes                                    | Yes             | Any client that supports this MSC               |
| The user, after an upgrade | Yes                                    | Yes             | Existing accounts claimed by an upgraded client |
| The custodian              | Yes                                    | No              | Custodial accounts with independent device keys |
| The bridge or bot operator | Yes                                    | No              | Service principals with their own device keys   |

<!-- markdownlint-enable MD013 -->

**Client-supplied genesis commitment.** A client generates $K_{\text{rot},1}$, stores it in secret storage beside the
cross-signing keys, and gives its server only $C_0$. The server builds the user's genesis link around $C_0$ and never
sees a rotation key. Secret storage is account data hosted by the custodian, so it is not a backup: if that server is
lost before the client has the secret locally, the ciphertext is gone with it. A client MUST keep the next rotation
private key, the master private key and at least one device private key on a device the user controls, and SHOULD offer
an export, as it does for the recovery key. Setting up a recovery key is what makes an account portable; keeping a local
copy is what makes that portability survive the custodian's death.

**Upgrading a custodial account.** The custodian signs a handover link whose `next_commit` is the client's commitment.
The client then immediately signs the next link with its own key. Both links are pushed to every room together, so the
custodian's consumed key sits below the tip everywhere (see Security considerations).

**Key destruction.** A rotation private key MUST be destroyed once its link is signed. A client keeps exactly one
rotation private key at any time: the next one.

**Cross-signing continuity.** When a user link carries `master_key`, verification anchored to that key carries over to a
new custodian unchanged. Room version N requires the user chain to carry the same `master_key` from genesis through
every successor link (§5.2.1). That holds only if clients anchor trust to the principal rather than to the
`display_user_id`, which changes on a move (§9).

### 4. Epoch events

Two state event types:

- `m.room.server_epoch`, with `state_key` set to the server principal.
- `m.room.user_epoch`, with `state_key` set to the user principal.

Each takes one of two forms, chosen by `content.status`.

#### 4.1 Active form

A principal's first epoch event in a room (its _introduction_) carries exactly one link, its genesis. Every later active
event carries a slice that extends the tip cited in `auth_events`. Introductions are genesis-only so that two concurrent
introductions always share an event; without that, a fork between them would leave nothing for a burn to anchor on
(§6.1, Appendix B T6).

The remaining fields restate the last link, for clients; they MUST match it exactly. For `m.room.server_epoch`, this
includes `server_name`, which MUST be equal to the `server_name` in the last server link. Principals in content
(`custodian`) use the identifier form of §2.6, `~` plus base64url, never raw base64url.

`signer_links` is optional. It carries a chain from genesis for the server that signs the event, and is used only when
that server has no `m.room.server_epoch` in the event's `auth_events` (§5.2). It never establishes state.

Alice moving to server B, which is new to the room (values from Appendices A and C):

```json
{
  "type": "m.room.user_epoch",
  "state_key": "@1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC4",
  "sender": "@1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC4",
  "content": {
    "status": "active",
    "links": [
      "AQLX7WCs3KM_rGKijWhTCREtN-J7Mpugy5XlyMK4CiRILgAAAAAAAAAB1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC5hU2rq0_w8J64NY8m7rU_HWSyJTMFxGDUF-5dINHoL-QleOMGo_zueCqciwSbM9XEJp1bxCnaO-2nOpAUEXMOzAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABlAYWxpY2U6c2Vjb25kLmV4YW1wbGUubmV0AYhLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LcUOXgdHVm_zl9yczv4fLzNWJdVkLGhTZ7b3BNCmM5mnR_2aPzio-PCUF2Mcd8FcxjPmPj6LA0qx_HEQy68Z3Bw"
    ],
    "height": 1,
    "tip": "UEaLAw0Mhs2oG7gdR4Uvmb5CR1Cn6fdue0Oi7vU-640",
    "custodian": "~CV44waj_O54KpyLBJsz1cQmnVvEKdo77ac6kBQRcw7M",
    "display_user_id": "@alice:second.example.net",
    "master_key": "bjLBl0Hwr4JgYSrpn9E9ijiURyLgiWTdI5c49VKmFTs",
    "signer_links": [
      "AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADu3wKdZIgiHS2gU13lQ0m5cjPpCTw2c5uUT5L6yPsLVQHQSrIydCu0qzoTaL1GFeTm0CJKtxoBa6-FIKMyyXeHNwASc2Vjb25kLmV4YW1wbGUubmV0s9U0QdC83GxE8-OC-CVro-HdghMDg0pCvKCIH64-LBs635zaLxZ3uw_09s5OfBapW4SEtHLqCxJcljyZaC5XAQ"
    ]
  }
}
```

Server A introducing itself. Its own genesis link goes in `links`, and its current chain goes in `signer_links`, so that
the event can be signed with A's current key rather than the key it had at genesis:

```json
{
  "type": "m.room.server_epoch",
  "state_key": "~xD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0to",
  "sender": "@1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC4",
  "content": {
    "status": "active",
    "links": [
      "AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAdVsvH5NcOZUt22d5grdb6k8_md577B5Ole2hr-nUL9gGKiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXAAQY2hhdC5leGFtcGxlLm9yZzUcNn2Mfs8e0w749C2rC65QIql3sGEyMw1OGthzePihV_gO8Ycx7-ppOUZXOrgSwDq5jrNRG6jl9B2K5Koy6gU"
    ],
    "height": 0,
    "tip": "xD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0to",
    "online_key": "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w",
    "server_name": "chat.example.org",
    "signer_links": [
      "AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAdVsvH5NcOZUt22d5grdb6k8_md577B5Ole2hr-nUL9gGKiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXAAQY2hhdC5leGFtcGxlLm9yZzUcNn2Mfs8e0w749C2rC65QIql3sGEyMw1OGthzePihV_gO8Ycx7-ppOUZXOrgSwDq5jrNRG6jl9B2K5Koy6gU",
      "AQHEPy89WKUPz_Vygr6lZ673w9AGJ1uuwbUtrnq4uQrS2gAAAAAAAAABxD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0tr6l-fHK-lyxY4vkvl8n818zLBFxH-Erg_mAYW8DCu5PgHtSSjGKNHCxurpAziQWZVhKVknOlxj-TY2wUYUrIc30QAQY2hhdC5leGFtcGxlLm9yZwGBOXcOqH0XX1ajVGbDTH7My42KkbTuN6Jd9g9bj8mzlNt58pAtHtL_0_jCGZszP3-VEo0LrVF-MXWMH-SHzCqehIn-MnJIjZ5xKvrOoU5x4T6GT7ZVVCnUDhslBU4ROgY"
    ]
  }
}
```

A principal whose chain does not fit in one event advances it across several consecutive events. Every PDU stays within
the 65536-byte limit.

#### 4.2 Burn form

A burn proves that one rotation key signed two different links at height `fork_height`. `parent` is the body both links
extend. `bridge` connects the room's tip to `parent` when the fork is above the tip.

```json
{
  "type": "m.room.user_epoch",
  "state_key": "@1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC4",
  "sender": "@-JnF4aSvVHTkH6od32T2l-7VSW4UP60G96-H9NOv5rA",
  "content": {
    "status": "burned",
    "fork_height": 1,
    "parent": "AQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABs3HgVEKGwTo9SBzPV39xKw8N7s0DKGQMuhaI-ci-oG8Q_Lz1YpQ_P9XKCvqVnrvfD0AYnW67BtS2ueri5CtLaAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABdAYWxpY2U6Y2hhdC5leGFtcGxlLm9yZw",
    "bridge": [],
    "branch_a": "AQLX7WCs3KM_rGKijWhTCREtN-J7Mpugy5XlyMK4CiRILgAAAAAAAAAB1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC5hU2rq0_w8J64NY8m7rU_HWSyJTMFxGDUF-5dINHoL-QleOMGo_zueCqciwSbM9XEJp1bxCnaO-2nOpAUEXMOzAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABlAYWxpY2U6c2Vjb25kLmV4YW1wbGUubmV0AYhLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LcUOXgdHVm_zl9yczv4fLzNWJdVkLGhTZ7b3BNCmM5mnR_2aPzio-PCUF2Mcd8FcxjPmPj6LA0qx_HEQy68Z3Bw",
    "branch_b": "AQJ0j81vylrMxQwBbInjMwUO0md-00pjBC7am4YSQ8FwpgAAAAAAAAABdI_Nb8pazMUMAWyJ4zMFDtJnftNKYwQu2puGEkPBcKa98hIB5ZNfOzRGaxl6GtllcJGhHJOsoUtuQyOZEXDCNdQK3hxj-wr-xDGZIRNwoZ3x_5keqag5gS_Qj6Qa_O8gAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABdAYWxpY2U6Y2hhdC5leGFtcGxlLm9yZ4hLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0L4Xbmeziiu-zcu7w0nSQVLe5u0VSfCMsswFMzUwKI0jjfWlhWh_7Y1BCxBmo2FmPRS8yJgwkh2XkR2LhCN8C0Cg"
  }
}
```

#### 4.3 Redaction

The whole `content` of `m.room.server_epoch` and `m.room.user_epoch` survives redaction. `custodian` in `m.room.member`
content survives redaction. `allow`, `deny` and `allow_ip_literals` in `m.room.server_acl` survive redaction, because
§5.5 now reads them during authorization. The top-level `device_certificate` field also survives redaction in full, so
receivers can verify the in-band certificate and device signature. The content of `m.room.create` already survives in
full.

### 5. Authorization rules

These rules add to those of room version 12.

#### 5.1 Auth event selection

Every event except `m.room.create` also includes:

- the `m.room.user_epoch` for its sender;
- the `m.room.server_epoch` for the sender's custodian;
- for a device-signed event, the sender's active `m.room.device_root`.

`auth_events` MUST cite only the sender's own identity state. It MUST NOT cite another member's `m.room.user_epoch`,
`m.room.device_root` or certificate. A member carries other members' identity state out of band in a registry describing
the target branch (§10.1), so `auth_events` stays $O(1)$ and does not grow with the group. A verifier MUST NOT infer
another member's identity from the sender's `auth_events`.

A self-targeted `m.room.member` event that changes custodian (§5.5) also includes `m.room.server_acl` and the
`m.room.server_epoch` of the previous custodian.

Epoch events additionally include, where present:

- `m.room.join_rules`;
- the epoch event for their own `state_key`;
- for a user epoch, the `m.room.server_epoch` of the custodian named in its tip.

#### 5.2 Signing

**Who may sign.** An event is valid only with valid signatures from all of its _required signers_. Signatures not
required by this room version are ignored. The user-principal signature namespace in `signatures` is defined by §5.2.1;
it does not replace or satisfy a server-principal signature.

<!-- markdownlint-disable MD013 -->

| Event                       | Required signer(s)                                                                                                  |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `m.room.create`             | The server whose chain is `content.creator_links.server`; also the creator user's device (§5.2.1)                   |
| `m.room.server_epoch`       | The subject server, when the principal itself sends it (§5.3 rule 2). The sender's custodian, when it is a relay.   |
| `m.room.user_epoch`, active | The custodian named in its own tip, when the principal itself sends it. The sender's custodian, when it is a relay. |
| All other user-sent events  | The custodian in the sender's `m.room.user_epoch` in `auth_events`; also the sender's device (§5.2.1)               |
| Burns (`status: "burned"`)  | The custodian in the sender's `m.room.user_epoch` in `auth_events`; no device signature (§5.2.1)                    |

<!-- markdownlint-enable MD013 -->

**Which key.** For a permitted signer $S$ other than the creator, the online key is the first of these that applies:

1. If the event is an active `m.room.server_epoch` advancing $S$'s own chain, the key at the tip of its `links`.
2. Otherwise, if `auth_events` contains $S$'s `m.room.server_epoch`, the key at its tip. If it is burned, $S$ cannot
   sign.
3. Otherwise, the key at the tip of `content.signer_links`, which MUST be a valid chain from $S$'s genesis.

For `m.room.create`, the key is the one at the tip of `creator_links.server`.

The key ID is `<prefix>:<height>`, where `<prefix>` is the §2.7 event key ID prefix of the signing key's `online_alg`
(`ed25519` today) and `<height>` is the signer's chain height. It is informative only; verification uses the algorithm
of the key found by rules 1 to 3. Device signatures keep `ed25519:<device_id>`.

Rule 2 comes before rule 3 on purpose. Where a room already knows a server's tip, `signer_links` cannot substitute an
older one; that is what stops a retired online key from being used in a room that has seen the rotation (Appendix B,
P5).

#### 5.2.1 User-device co-signatures

Every event whose `sender` is a user principal MUST carry both the permitted custodian signature from §5.2 and a device
signature, except `m.room.user_epoch` events (active or burned) and `m.room.server_epoch` events. The chain links
authorize epoch events and burns; the device signature MUST NOT replace those rules. `m.room.create` is co-signed by the
device belonging to the user in `content.creator_links.user`. Because a `leave` sent as a user is an ordinary user-sent
event, a custodian cannot author one on the user's behalf, so it cannot pre-emptively remove a user who is about to
move. It can still refuse to submit the user's events.

The active user chain MUST contain a `master_key`. A user chain used in room version N MUST set it in genesis and repeat
the same key in every successor link. A custodian MUST NOT be able to replace or remove this key by advancing the chain.
Losing or compromising the master key therefore requires a new user principal; recovery is not defined here. The master,
self-signing and device private keys MUST NOT be held or escrowed by the custodian.

The event carries the device certificate in the top-level `device_certificate` object. It MUST contain:

- `version`: the integer `1`, the certificate format version. A JSON `true` or `1.0` MUST be rejected; the value is not
  coerced;
- `device_id`: an ASCII identifier matching `[A-Za-z0-9._-]{1,255}`. It is the Matrix device ID of the session that
  holds `device_key`; one device ID names one device key for the life of the principal;
- `device_key`: the unpadded base64url Ed25519 public key of the device;
- `self_signing_key`: the unpadded base64url Ed25519 public key of the user's self-signing key;
- `self_signing_signature`: the master key's signature over the self-signing key certificate defined below;
- `device_key_signature`: the self-signing key's signature over the device key certificate defined below.

A receiver MUST reject a certificate whose `version` it does not implement, and MUST ignore unknown fields when the
version is `1`, so a future field can be added without a room version change. The device signature covers the whole
certificate object, so a server cannot add or alter a field.

The self-signing certificate is the canonical JSON object
`{"principal": sender, "purpose": "self_signing", "key": self_signing_key}`. The device certificate is
`{"principal": sender, "device_id": device_id, "key": device_key}`. The master and self-signing signatures MUST verify
under the ZIP-215 rules over the bytes `matrix-cygnus-device-cert-v1\0` followed by the respective certificate's
canonical JSON. The master key MUST equal the key in the sender's `user_epoch` within `auth_events` (or the create
event's user chain). The master key MUST certify the self-signing key, and the self-signing key MUST certify the device
key. Private keys for all three levels MUST remain outside the custodian's control. An account MAY have multiple
certified devices; each event carries the certificate for the one device that signed it.

The device signature is stored in `signatures[sender]["ed25519:" + device_id]`. It MUST verify under `device_key`, using
the ZIP-215 rules, over `matrix-cygnus-device-event-v1\0` followed by the canonical room-version-N event signing object:
the event after room-version-N redaction, with `event_id`, `signatures`, and `unsigned` removed. The signing object MUST
include `device_certificate`. The room-version-N redaction algorithm MUST preserve this field, so the certificate and
event reference hash remain available for verification. All other event fields, including `content`, `room_id`,
`sender`, `state_key`, `prev_events`, `auth_events`, `depth`, and `origin_server_ts`, are covered by the device
signature or by the signed content hash in that object. The custodian signature is then added in the ordinary
server-principal entry of `signatures`. These signatures decide authorization, so they use the same verification rules
as links (§2.4): every implementation must accept exactly the same signatures.

The device certificate travels with every signed event; receivers MUST NOT query `/keys/query` or use locally cached
cross-signing data to authorize it. Unknown device keys or invalid certificate/signature material cause the event to be
rejected. Except for the epoch events and burns listed above, every user-sent event requires a device signature,
including messages, membership and power-level changes. Services, bridges, bots and automated clients MUST have a
non-escrowed device key for each sending principal. A custodian may refuse to send an event, but MUST NOT substitute its
own signature for the required device signature.

The certificate is repeated on every user event. In the example its compact JSON is 384 bytes, its signature entry 156,
and the top-level field name 21, so co-signing adds about 560 bytes per user event: 73% over the same message without
it. This allows verification without a local device-key cache, at the cost of that repeated federation data, which
weighs more on short events. The stable device key and identifier also let observers correlate use of that device across
rooms, in addition to the user's already stable principal.

**Client-built envelope.** The device, not the custodian, builds the envelope it signs. It chooses `prev_events`,
`auth_events`, `depth` and `origin_server_ts` from its own view of the room (§9), computes `hashes`, and signs. The
custodian then only co-signs: it MUST NOT add, remove or change any field the device signature covers. It may accept the
event or reject it, for example because `auth_events` do not authorize the sender at the chosen `prev_events`, or
because `origin_server_ts` is outside the custodian's skew bound (§9). A rejection carries a fresh tip bundle so the
device can rebuild and sign again. This removes the draft round trip, and it means the custodian can no longer choose
the tip the device signs against. `origin_server_ts` is therefore a device-asserted time that the custodian merely
bounds, as it already is for appservice-timestamped events. Receivers MUST NOT treat it as a trusted clock.

Device co-signing proves that a certified user device approved the event envelope, including its placement. It does not
prove that the device's view of the room was honest or current: the custodian supplies that view, and can serve a stale
one. A device can therefore still be induced to sign against a historical tip, and a genuine signed event can be
withheld and replayed later. Stale extremities are tolerated; staleness is an attack only when combined with replay or
equivocation. Closing that requires a separate room-checkpoint rule (Open Problem 2).

#### 5.3 Active epoch events

1. **Chain.**
   - With no epoch event for this key in `auth_events`, `links` MUST be exactly one genesis link whose digest is the
     `state_key`.
   - Otherwise that event MUST be active, and `links` MUST be a valid slice from its tip.
   - In both cases, `kind` MUST match the event type, and the restated fields MUST match the last link.
2. **Sender.** At least one of the following MUST hold:
   - _The principal sends it._ For a user epoch, `sender` equals `state_key`. For a server epoch, the sender's
     `m.room.user_epoch` in `auth_events` names the `state_key` as custodian.
   - _It is a relay._ An epoch event for this key exists in `auth_events`, and the sender has membership `join` in
     `auth_events`.
3. **Admission.** The sender MUST meet at least one of:
   - is a creator;
   - has membership `join`, `invite` or `knock` in `auth_events`;
   - the join rule in `auth_events` is `public`, `knock`, `restricted` or `knock_restricted`.
4. **Signature**, per §5.2.

No power level is required: epoch events say who a principal is, not what it may do. Rule 3 caps the cost of junk epoch
events at what a junk join costs today. All four rules read only the event and its own `auth_events`; §6 depends on
that.

**Why relays are safe.** Links after genesis authenticate themselves with rotation keys, so a relay cannot add anything
the principal did not sign. Relaying a user's move to a new custodian does not let that custodian act for the user until
it signs the rebinding join itself (§5.5), and it immediately ends the old custodian's ability to act. Relays exist so
that any joined member can bring a stale room up to date; that is the defence against prefix replay (Security
considerations).

Introductions cannot be relayed. Only the principal, or a user custodied by the server being introduced, may introduce
it.

#### 5.4 Burn events

Let $A$ be the active epoch event for this key in `auth_events` (it MUST exist), with tip $T$ at height $g$. Let $f$ be
`fork_height`.

1. $f \ge \max(1, g)$. A fork below the tip the room already holds is stale and MUST be rejected.
2. If $f = g$:
   - `bridge` MUST be empty;
   - $\text{BLAKE3}(\texttt{parent})$ MUST equal $T$'s `prev`;
   - `branch_a` MUST be $T$.
3. If $f > g$:
   - `bridge` MUST be a valid slice of $f - 1 - g$ links from $T$;
   - `parent` MUST be the body of the last bridge link, or of $T$ if `bridge` is empty.
4. `branch_a` and `branch_b` MUST each pass `verify_link` against `parent`, and their digests MUST differ.
5. The sender MUST have membership `join` in `auth_events`. The signature follows §5.2.

Any joined member may send a burn; the proof checks itself. A burned key cannot become active again (§5.3 rule 1), and
cannot be burned twice ($A$ must be active).

Rules 1–3 make every burn tip-anchored. A fork below the room's tip can only come from a consumed key, so it is ignored.
A fork must also connect to the room's own chain, so a holder of an old key cannot build a private chain and fork that
instead (Appendix B, T3).

#### 5.5 All other events

Let $U$ be the sender and $C$ the custodian in $U$'s `m.room.user_epoch` in `auth_events`.

1. $U$'s `m.room.user_epoch` and $C$'s `m.room.server_epoch` MUST be present and active.
2. If `auth_events` holds an `m.room.member` for $U$, its `content.custodian` MUST equal $C$. Self-targeted
   `m.room.member` events are exempt; they set the binding.
3. A self-targeted `m.room.member` event MUST carry `content.custodian` equal to $C$.
4. **Rebinding.** Consider a self-targeted `m.room.member` with membership `join`, where $U$'s current membership is
   `join` under a different custodian $C_{\text{old}}$.
   - Reject it if `m.room.server_acl` in `auth_events` denies $C_{\text{old}}$, unless the join rule is `public`.
   - Denial is evaluated against $C_{\text{old}}$'s principal ID and the `server_name` in $C_{\text{old}}$'s
     `m.room.server_epoch` in `auth_events`.
   - A user refused here can still leave and rejoin under the room's normal join rules.

Rule 2 is what ends an old custodian's authority. Once $U$'s epoch names a new custodian, the old one's events fail.
Rule 4 is where room policy gets a say. A user who moved can send nothing (rule 2) until a rebind passes, and the rebind
is checked against the ACL using only room state.

#### 5.6 `m.room.create`

`content.creator_links` holds `server` and `user` chains, each from genesis. The event is valid only if:

- the user chain's genesis digest is `sender`;
- the user chain contains a `master_key` from genesis (§5.2.1);
- the user chain's tip names the server chain's genesis as custodian;
- the tip's `display_user_id` matches the server tip's `server_name`;
- the server signature verifies under the server tip's online key (§5.2);
- the creator-device signature verifies under the user chain's master key (§5.2.1).

`additional_creators` holds user principals. The room ID is derived exactly as in room version 12: `!` followed by the
create event's reference hash. That binds both chains into the room ID. A create event MAY also carry
`tk.nutra.cygnus.dmls` (§10); that object does not affect these checks.

Then, in order (the creator's custodian sends the epoch events, which carry no device signature, §5.2.1; the creator's
device signs the join):

1. its `m.room.user_epoch` introduction, with `signer_links`;
2. its server's `m.room.server_epoch` introduction, with `signer_links`;
3. advancement events for either chain that is past genesis;
4. its join.

Appendix C has this sequence as signed PDUs.

#### 5.7 `m.room.server_acl`

In room version N, `m.room.server_acl` events may include principal entries alongside domain names. Any entry in `allow`
or `deny` that begins with `~` is a principal identifier and MUST be the canonical encoding, verified by round-trip
(formatted as `~` followed by the 43-character unpadded URL-safe Base64 encoding of a 32-byte principal digest, where
re-encoding the decoded bytes matches the input string exactly). An `m.room.server_acl` event containing an entry
beginning with `~` that violates this format (including non-canonical trailing bits, padding, standard Base64 characters
`+` or `/`, incorrect length, or wildcards like `~*`) fails authorization and MUST be rejected. Other entries are server
names and keep the room version 12 wildcard semantics.

### 6. State resolution

Room version N uses state resolution v2.1 ([MSC4297](https://github.com/matrix-org/matrix-spec-proposals/pull/4297))
with four changes:

1. Epoch events are taken out of the full conflicted set and resolved by Pass 0, below, before anything else.
2. The partial state used for iterative auth checks starts as $R_{\text{epoch}}$, the output of Pass 0, instead of
   empty. Keys Pass 0 resolves to nothing are left out.
3. `m.room.server_acl` is a power event, because §5.5 rule 4 now reads it.
4. The resolved state is the unconflicted state, plus $R_{\text{epoch}}$, plus the v2.1 result for everything else.

The §5.5 rules apply during iterative auth checks against the partial state, falling back to the event's own auth events
as usual. As a result, when a custodian change resolves, conflicted events sent through the old custodian fail. This
works the same way as conflicted events from a user who was banned concurrently. Unconflicted state is never re-checked.

#### 6.1 Pass 0

For each epoch key, let $V$ be its events in the full conflicted set. Every member of $V$ already passed §5.3 or §5.4
against its own auth events. Pass 0 does not re-run auth against partial state. That is what keeps it independent of
membership, power levels and ACLs, so it cannot form a cycle with Passes 1 and 2.

For an active event $a$, $\text{chain}(a)$ is the full chain from genesis, assembled through the same-key epoch events
in its auth chain. For a burn $b$ with anchor tip height $g$, $\text{claim}(b)$ is its anchor's chain up to height
$\min(f - 1, g)$, followed by its `bridge`. That covers heights $0 \dots f - 1$.

1. Split $V$ into actives $A$ and burns $B$. If $A$ is empty, select the burn with the smallest (`fork_height`,
   `event_id`), or nothing if $B$ is empty too. ($A$ is empty only when every branch being merged resolved to a burn for
   this key; otherwise active candidates are present and burns are evaluated for liveness in step 3.)
2. Classify $A$:
   - **Linear:** every $\text{chain}(a)$ is a prefix of the longest one. Let $J$ be that chain and $\tau = |J| - 1$, the
     tip height $H$.
   - **Forked:** otherwise. Let $d$ be the first height at which two maximal chains differ. Let $J$ be their common
     prefix (heights $0 \dots d-1$) and $\tau = d$.
3. A burn $b$ is _live_ iff all of the following hold:
   - $f \ge \tau$;
   - $\text{claim}(b)$ agrees with $J$ at every height below $\min(f, |J|)$;
   - in the linear case with $f = H$, one of its branches is $J$'s link at $H$.
4. If any burn is live, select the one with the smallest (`fork_height`, `event_id`).
5. Otherwise, if linear, select the active event whose chain is $J$, with the smallest `event_id`.
6. Otherwise (forked, no live burn), **freeze**: consider the candidate set $A^+$ of all active epoch events for this
   key in $A$ and in the auth chains of $A$. Select the event in $A^+$ with the longest chain that is a prefix of every
   maximal chain in $A$ (one that is not a proper prefix of another), smallest `event_id` on ties. Because every event's
   auth chain traces back to genesis, and first introductions carry only the genesis link (§5.3), such an event always
   exists.

Why it is built this way:

- **The threshold is the divergence point, not the highest height.** Height is free to inflate on a forged branch:
  whoever holds the duplicated key commits to keys of their own and keeps extending. A stale test against the highest
  height lets the forger discard the honest burn (Appendix B, T2).
- **A fork with no burn freezes instead of picking a branch.** Both branches are validly signed, so any deterministic
  pick between them can be steered by the holder of the duplicated key. Grinding a digest tie-break takes about two
  attempts. Freezing gives nobody a win. It leaves the room at a tip below the fork, where the burn is tip-anchored and
  therefore accepted.
- **Burns are mandatory.** A server that resolves a forked key MUST send a burn for it. Any server with a joined member
  can.

### 7. Flows

**Creating a user principal.** A supporting client creates its non-escrowed cross-signing and device-key hierarchy. The
holder of the rotation key supplies the next-key commitment, and the client supplies the public master key:

```http
POST /_matrix/client/unstable/tk.nutra.cygnus/principal
{
  "master_key": "<base64url Ed25519 public key>",
  "next_commit": "<base64url C_0>"
}
→ { "principal": "@…", "links": ["<base64url L_0>"] }
```

The returned genesis link MUST commit to `master_key`. Before accepting it, the client MUST verify that the parsed link
contains the supplied `master_key` and `next_commit`, and that the returned principal is the digest of that link. A user
without a supporting client and non-escrowed master/device keys cannot send as a user in room version N; the homeserver
cannot create or escrow those keys on their behalf.

**Joining.** The joining server sends up to five events, each citing the previous:

1. the user's `m.room.user_epoch` introduction (genesis only), with `signer_links` if the server is new to the room;
2. an advancement of the user's chain, if it is past genesis;
3. the server's own `m.room.server_epoch` introduction, with `signer_links`, if the server is new to the room;
4. an advancement of the server's chain, if it is past genesis;
5. the join.

`make_join` and `send_join` carry them as additional state events.

**Server key rotation.** The operator signs the next link with the rotation key and destroys that key. Nothing is
broadcast. A room keeps the server's old tip until the server next needs to act there, and the rotation is room-scoped
and lazy:

- Before its first event in a room after rotating, the server MUST send one or more active `m.room.server_epoch`
  advancements there, each signed under rule 1 of "Which key" in §5.2. Until it does, the room still holds the old tip
  and the server cannot sign in it with the new key. If the advancement does not fit in one event, the server must still
  hold the online key at each intermediate tip; it avoids this by advancing before the outstanding slice grows past one
  PDU.
- A server that is new to a room introduces itself with its current chain in the join sequence below, so joining never
  touches unrelated rooms.
- Rooms where the server has joined users but sends nothing cost nothing. Any member server MAY relay the advancement it
  learns about (Relaying, below).
- When a rotation retires a key that may be compromised, the operator SHOULD serve the new chain at its principal lookup
  endpoint (§8), and a server that cannot resolve a signer's tip SHOULD refresh it from there. The operator MAY also
  push the advancement to every room, and any member MAY relay it, but the protocol does not require a broadcast.

Cost is $O(\text{rooms the server speaks in})$, spread over time.

**Freshness.** A room's `m.room.server_epoch` for a server constrains only events signed by that server in that room. A
room that has not seen an advancement continues to accept the retired online key from that server (§5.2 rule 2, Appendix
B P5) until it is advanced: by the server itself, by a member relaying the newer chain, or after a receiver refreshes
the chain from §8. Lazy rotation therefore bounds the cost, not the exposure. Immediate revocation is a policy choice of
the rotating operator, not a correctness requirement of the room. This is the room-local form of the lagging-tip case
recorded as G2 in Appendix B.3: an accepted tradeoff, not a new gap.

**Renaming a server.** A server MAY change its `server_name` while keeping its principal. The name is in the server
payload and `verify_link` (§2.5) does not require it to be constant, so a rename is an ordinary chain advancement:

1. The operator configures `new.example` with normal server discovery (`.well-known` or SRV) and TLS.
2. The operator signs $L_{h+1}$ whose server payload names `new.example`, commits to $K_{\text{rot},h+2}$, and destroys
   $K_{\text{rot},h+1}$. The `online_key` MAY change or stay the same.
3. The operator publishes the chain through the new link at `new.example`'s principal lookup endpoint (§8), and confirms
   that the endpoint answers with the principal.
4. The server sends an active `m.room.server_epoch` advancement to each room version N room as it next acts there,
   exactly as for a key rotation. The restated `server_name` follows the equality rule in §4.1.
5. Receiving servers verify the advancement under §2.5 and then use `new.example` when routing to the principal. Until
   the new name passes §8 verification it is unverified: the chain is valid, but clients are not told the name is
   verified.

The operator SHOULD keep `old.example` answering for the same principal for at least 30 days after the advancement is
published, by delegating discovery to `new.example` and continuing to serve client-server requests for users whose
`display_user_id` still names the old domain. If a different principal later answers for `old.example`, that is domain
reuse, not a continuation of the rename; the old principal's binding becomes _contested_ under §8.

**Users and a rename.** A rename does not rewrite the `display_user_id` in any user link. An ID keeps the name carried
by its current link, and §8 shows it as verified only while that name verifies for the user's custodian. Once the old
name stops verifying, the principal, memberships and power levels are unchanged but those display IDs are no longer
shown as verified. To move an ID to the new name, the user signs a user link whose `display_user_id` names `new.example`
and whose `custodian` is unchanged, and the server relays the usual `m.room.user_epoch` advancement; for a custodial
account the custodian signs that link. An operator SHOULD keep the old name verified until its users have had time to
make that change. Clients SHOULD treat the principal as the stable identity and the display ID as a label.

**Moving to another server.**

1. The client signs a user link naming the new custodian, with a `display_user_id` on the new server.
2. The client hands the link to the new server:

   ```http
   POST /_matrix/client/unstable/tk.nutra.cygnus/principal/import
   {
     "links": ["<base64url L_h>"],
     "revoked_device_ids": ["<device_id>", "…"]
   }
   ```

3. For each room the user is in, the new server sends:
   - the `m.room.user_epoch` advancement, with `signer_links` if it is new to the room;
   - its own `m.room.server_epoch` introduction (and advancement), if it is new to the room, with the user as sender.

   The rebinding join is a user-authored event and needs the user's device signature (§5.2.1), so the client sends it
   per room through `event_draft` and `send_signed` after the import succeeds.

The request carries the device IDs the user has revoked so the new custodian starts with the same refusal list (§9);
otherwise a move forgets the revocation. This is authenticated client data for the new custodian's local policy. It does
not reach rooms, former custodians, or other servers. The client MUST retain that list locally, beside its keys.

The old server takes no part. For custodial accounts, the old server signs the link instead.

**Relaying.** Any server with a joined user MAY relay a principal's newer links into a room, as an epoch event sent by
that user and signed by that user's custodian (§5.3 rule 2). Servers SHOULD relay what they learn from chain freshness
checks (§8).

**Domain reuse.** A new owner of a domain mints a new genesis and inherits nothing. Peers that reach the domain and find
a different principal stop routing to the old one there. The old principal keeps its identity and can be routed again if
its holder signs a link with a new `server_name`.

**Upgrading from room version 12.**

1. _User accounts and sessions:_ A user can enter room version N only after their account has a non-escrowed
   cross-signing master key and a client that supports client-built event signing (§9). A client provisions the master
   key and certifies its device keys; the homeserver MUST NOT generate or hold their private parts. Existing Olm/Megolm
   ratchet sessions can continue, but legacy clients cannot send user-authored events to room version N.
2. _Client-Server API:_ The homeserver translates the authenticated account to its user principal, supplies the tip
   bundle (§9), verifies the client-built, device-signed event, and adds its custodian signature. On `/sync`, it returns
   `display_user_id` and `unsigned["tk.nutra.cygnus.name_verified"]`. This is not transparent to clients: they must
   implement device certification and full-event signing.
3. _The upgrade handshake:_ Room upgrades build on the MSC1501 predecessor model. An admin creates the new room version
   N room, with `creator_links` in `m.room.create` and `content.predecessor` pointing to the version 12 room. The
   version 12 room is closed with an `m.room.tombstone`.

   Participating homeservers that observe the tombstone can prepare re-joins for their local members, but each user join
   requires that user's device signature. Members without an available room-version-N client and device cannot be
   re-joined by the server and lose access to the upgraded room until they return with a signing device:
   - For a room with $M$ members across $S$ servers (e.g. 10,000 members across 200 servers), server epoch introductions
     and advancements are shared per server ($2S \approx 400$ events). Each member requires a user epoch introduction
     and a member join ($2M \approx 20,000$ events). The baseline is approximately $2M + 2S \approx 20,400$ state
     events. It assumes every migrating member starts at genesis; a member whose chain is already past genesis also
     needs an advancement event, so this is a floor.
   - 20,000 events remains a heavy burst that can cause federation backlogs and state resolution spikes during mass
     re-joins. Members on un-upgraded clients or offline devices cannot be migrated by third parties. A server batch
     attestation cannot substitute for a user's device signature (item 4).

4. _Batch attestation is not compatible with this design._ A companion extension could compress re-joins for accounts
   that do not require device co-signing, by having each server attest to all of its local members' joins in one event.
   Room version N requires a device signature on every user-authored event, and an event's `signatures` object is keyed
   by sender, so one server-signed event cannot carry the device signatures of many different users. This proposal
   therefore does not include the optimization. A future room version that defines a multi-sender attestation, or a
   different authorization mode, would need its own rules.

### 8. Federation

**Principal lookup.**

```http
GET /_matrix/federation/unstable/tk.nutra.cygnus/principal[?user_id=@alice:example.org]
→ { "principal": "~…" or "@…", "links": [ … ] }
```

Without `user_id`, it returns the responding server's chain; with one, it returns that local user's chain. In either
response, `links` MUST contain every link in height order from genesis through the current tip. Each link is verified
against its predecessor. What the request proves is the binding between the name that was asked and the principal that
answered. This endpoint is one possible source of chain links; it is not the authority for the link chain itself.

**Name verification.** A server MUST NOT present any `server_name` it claims for a principal, or a user's
`display_user_id`, to its clients as verified until both of these hold:

- it has resolved that `server_name` through normal server discovery, over TLS, and called the lookup endpoint;
- the endpoint answered with the same principal.

A user's `display_user_id` is verified only if its server part equals a verified name of the custodian. This check used
to sit in event auth; it moved here because a relayed user epoch need not carry its custodian's chain, and because
display is the only place it matters.

A principal MAY hold more than one verified name at a time; a rename (§7) uses this to keep the old name working during
the transition.

**Binding states.** For each `(server_name, principal)` pair a server records one of these states:

- _verified_: the most recent successful lookup for the name returned this principal;
- _unverified_: this pair has never been verified;
- _formerly verified_: this pair was verified, the most recent lookup attempt failed (DNS, TLS, timeout, or unreachable
  endpoint), and no later successful lookup has superseded that result;
- _contested_: this pair was verified, but the most recent successful lookup for the name returned a different
  principal. Failed lookups do not change a contested binding.

Lookup results update all recorded bindings for that name. On a successful lookup returning principal $Q$, $(N,Q)$
becomes _verified_; every other pair for $N$ that has ever verified becomes _contested_, and pairs that have never
verified remain _unverified_. On a failed lookup, only a currently _verified_ pair becomes _formerly verified_;
_contested_ and _unverified_ pairs remain unchanged. A later successful lookup returning an earlier principal makes that
pair _verified_ again and leaves the other previously verified pairs _contested_. Thus a failed lookup cannot turn a
contested former owner into an admitted _formerly verified_ binding.

A name has at most one _verified_ principal at a time. A contested binding is not permanent: if a later successful
lookup returns that principal, it becomes _verified_. Servers SHOULD retry a name whenever any recorded pair for it is
_contested_ or _formerly verified_, using exponential backoff and jitter with a configured maximum retry interval.
Clients show _contested_ and _formerly verified_ bindings differently from _verified_ ones, and show the principal
beside the name. This is the one place DNS still matters, and it sits entirely outside event auth and state resolution.

A successful lookup for a different principal does not by itself distinguish legitimate domain reuse from a takeover.
DNS propagation and lookup timing can also leave different servers with different latest successful observations. A
mismatch changes ingress and display, not room state or history; failed lookups preserve _contested_ state rather than
restoring the previously verified principal.

**Server ACLs at ingress.** The authenticated transport supplies principal $P$ and origin name $N$. The room's active
server epoch for $P$ supplies tip $T$. The origin name MUST equal a `server_name` in a validated branch of $P$ whose
common prefix with $T$ reaches $T$ and whose matching link is at height at least $T$'s height. This permits a rename
advancement to arrive under its new name before that room has processed the advancement, while excluding aliases from
before the room's accepted tip. If no epoch tip exists, use the tip of the validated origin chain used for this ingress
as $T$. The epoch event's restated name follows §4.1. An entry beginning with `~` is a principal identifier encoded as
`~` followed by the canonical, unpadded base64url encoding of the 32-byte principal digest; matching is case-sensitive.
The §5.7 event-auth rule rejects malformed principal entries. Other entries are server names and keep the room version
12 wildcard semantics.

The federation transaction MAY include `tk.nutra.cygnus.origin_link_chains`, an array of complete ordered link arrays,
each beginning at genesis and extending through a link that carries the origin name. The origin SHOULD send this field
only when it has reason to believe the receiver lacks its history, such as on first contact or just after a rename. Its
serialized UTF-8 JSON value MUST NOT exceed 65,536 bytes in one transaction. A receiver may instead use locally held
validated links, including links learned from epoch events or a lookup response; every link is verified against its
predecessor and principal $P$. A receiver that already has validated history through $T$ needs no lookup before
evaluating ingress. Links extending $T$ may arrive in the transaction or through the epoch advancement. Link source does
not change authority: room state still determines the accepted tip and fork handling. An origin whose bundle would
exceed the limit MUST omit the field. A receiver MUST ignore an oversize field rather than reject the transaction. When
the field is omitted or ignored, the receiver can obtain complete history through the principal lookup endpoint; first
contact may be deferred if no complete history is available.

- A `deny` entry matches if it matches $P$, $N$, or any `server_name` in any validated branch of $P$ the receiver has
  seen. Historical-name matching requires validated history from genesis. A receiver with this history through $T$
  evaluates locally; otherwise it can use supplied links, epoch-event links, or another source and validate them. Only
  true first contact with no complete history available or supplied may be deferred or rejected transiently. A name deny
  follows the history of any branch the verifier has seen; a principal deny follows $P$ directly.
- A principal `allow` entry matches $P$ exactly, independent of $N$ and its binding state. This is the rename-stable
  form.
- A name `allow` entry matches only when it matches the origin name $N$ and the $(N,P)$ binding is _verified_ or
  _formerly verified_. A historical name cannot satisfy `allow`; live DNS for an old name does not make it the
  principal's permitted origin name. _Formerly verified_ applies only to the same origin-name and principal pair,
  preserving admission across transient lookup failures without admitting a different principal.
- A _contested_ binding never satisfies `allow`. It returns to _verified_ only after a successful lookup again returns
  the earlier principal.

A name `allow` entry is only as strong as DNS/TLS control of the permitted origin name: a new owner who verifies that
name is a different principal and is admitted by the name entry. Rooms that must survive a change of domain control need
principal entries.

A rename therefore does not require a room to rewrite ACLs that name the principal, but name-based `allow` entries do
not follow the principal to a new name. Rooms that must survive a rename SHOULD use principal entries, and operators
renaming a server SHOULD ask moderators of allow-listed rooms to add the new name before the old one is decommissioned.

**Chain freshness.** When an epoch event introduces a principal, or advances one by more than one link, the receiving
server SHOULD fetch that principal's links: for a server, from a verified name for it, normally the `server_name` in the
room's epoch; for a user, from the custodian named in the room's state and, if the user's current custodian is known to
it from elsewhere, from that one too. Then:

- if it receives links that extend the room's tip, it SHOULD relay them (§7);
- if it receives links that conflict with the room's chain at or above the tip, it SHOULD send a burn.

**Soft failure.** Matrix federation's existing soft-fail handling applies when an incoming event passes authorization
against its historical state but fails authorization against the receiving server's current state. Such an event is kept
for history and backfill, but is not relayed to clients or referenced by new local events. It may still participate in
state resolution if a later event references it. This does not address G1 (Appendix B.3): §5.2 selects the signing key
from the event's `auth_events`, and §5.5 reads the custodian from the same state. The draft gives no rule by which a
plain online-key rotation makes an event citing the superseded epoch fail current-state authorization, so that event is
not soft-failable on this basis. Soft failure does apply when the custodian changes and §5.5 against current state names
a different signer; §6 already handles that case at merge. Where it applies, soft failure remains local, says nothing
about when the event was created, and is not a breach boundary. For users, a server may not know a newer epoch at all
(open problem 1).

**Transport.** Request authentication (`X-Matrix`) is unchanged. A receiving server maps the request origin to a
principal through the verified name binding. This MSC removes notaries from event verification, not from transport.

### 9. Client-server

**Signing user events.** A client builds and signs user-authored events itself (§5.2.1). The homeserver supplies the
material, verifies the result, adds its custodian signature and federates it; it does not choose any signed field.

_Tip bundle._ For each room it has joined, the client keeps a bundle delivered by `/sync` or a persistent connection
(for example a WebSocket), and fetches it on demand from:

```http
GET /_matrix/client/unstable/tk.nutra.cygnus/tip_bundle/{room_id}
```

The bundle holds the room's current forward extremities and the events a sender's `auth_events` can cite: the
`m.room.create` event, the sender's `m.room.member`, `m.room.power_levels`, `m.room.join_rules`, and the epoch events of
§5.1. Every event is sent in full, so the client verifies signatures against the DAG alone (§2.4, §5.2) rather than
trusting the homeserver's selection. A bundle MAY be sent as a delta against an event ID the client names, and MAY use
compact encodings such as a bitmap over a previously sent event list. Those are transport choices; the client MUST
resolve every ID it cites to a verified event it holds.

#### Building

The client:

1. chooses `prev_events` from the bundle's extremities, and MUST include its device floor (below);
2. selects `auth_events` by §5.1 and the room version 12 rules, from the state at those `prev_events`;
3. sets `depth` to one more than the greatest depth among `prev_events`, and `origin_server_ts` to its own clock;
4. computes `hashes` over the content, and attaches `device_certificate`;
5. signs the event signing object (§5.2.1), placing the signature at `signatures[sender]["ed25519:" + device_id]`.

For room creation, `room_id`, `prev_events` and `auth_events` are absent as specified by the room version. A client that
cannot resolve room state, such as a light client, MUST use assisted mode (below).

#### Sending

```http
PUT /_matrix/client/unstable/tk.nutra.cygnus/send_signed/{transaction_id}
```

The body is `{"event": <signed event>}`. The homeserver MUST verify the device certificate and signature, and MUST
refuse to sign for a device ID its user has revoked through the client-server device management API, even when the
certificate verifies. Revocation is by device ID and is permanent for the principal: a revoked ID stays refused even if
a later certificate binds it to a new key, so a client MUST pick a fresh device ID for a new device. The client MUST
retain the revoked device IDs and present them on import (§7). That refusal is a local control, not a room-level
revocation (see Security considerations). The homeserver then runs ordinary event authorization at the chosen
`prev_events`, requires `origin_server_ts` within its skew bound of its own clock, adds its custodian signature, and
federates. It MUST NOT alter any signed field or replace the device signature. If it rejects the event for stale or
unauthorized placement or for skew, it returns a fresh tip bundle with the error. Retrying a transaction with the same
`transaction_id` and event MUST return the same event; reusing the transaction ID with different signed material MUST
fail.

#### Assisted mode

A client that cannot build the envelope MAY ask the homeserver for a proposal:

```http
POST /_matrix/client/unstable/tk.nutra.cygnus/event_draft
```

The body contains `room_id` when applicable, `type`, `content`, an optional `state_key`, `transaction_id` and
`device_certificate`. When joining a room the server has no joined user in, it also carries `via`, a list of server
names the server may use to reach a resident server. The response is `{"event": <event signing object>}`, with the
homeserver's choice of `sender`, `origin_server_ts`, `depth`, `prev_events`, `auth_events` and `hashes`, and no
`event_id`, `signatures` or `unsigned`. The client MUST verify that the room, sender, type, state key and content match
what it retained, MUST verify the content hash, MUST apply the device floor, SHOULD apply the stale-epoch check below,
and MUST authorize the content under its normal UI policy before signing and submitting through `send_signed`. Assisted
mode gives the custodian back the choice of tip; the device floor is then the only defence against a stale one. Both
modes need the device online when it signs; offline clients may prepare content, but cannot pre-sign its eventual DAG
position.

**Device floor.** A client MUST retain, per `(user, device_id)` and room, the event ID of the last event the homeserver
returned from `send_signed`. Every event it signs MUST list that ID in `prev_events`, and in assisted mode it MUST
refuse a draft that does not. Direct inclusion is enough: the client does not need the full DAG. The floor advances only
after `send_signed` confirms the event, so an abandoned or rejected event never becomes the head. If a confirmed event
later proves unavailable, the client MUST refuse to sign from an earlier floor and report the loss; it MAY fall back
only with the user's explicit consent. A custodian that falsely acknowledges an event and then drops it can still deny
service; the client must not silently roll back. The floor is per device; one device's head says nothing about
another's. It uses one of the 20 `prev_events` slots. The client SHOULD also refuse to cite `auth_events` for older
epochs than the newest it has observed for those principals; that check depends on the bundle, which the custodian
supplies, so it is a heuristic, not a protocol guarantee.

- In room version N rooms, events and state carry principals. Clients render a user from the room's `m.room.user_epoch`
  for them: `display_user_id`, with `unsigned["tk.nutra.cygnus.name_verified"]` set by the server per §8.
- Clients MUST key cross-signing trust to the principal, not to `display_user_id` or a legacy user ID, so verification
  survives a move.
- When two principals in a room display the same user ID, clients MUST distinguish them, for example: _"not the same
  account as the earlier @alice:example.org"_.
- To invite, kick or ban by user ID, clients first resolve the principal:

  ```http
  GET /_matrix/client/unstable/tk.nutra.cygnus/principal?user_id=…
  ```

- `m.mentions.user_ids` contains principals.
- The next rotation private key is stored in secret storage under the name `m.principal.rotation_key` and is also kept
  locally on at least one device the user controls. Secret storage is hosted by the custodian; a client that has only
  the server copy loses the key with the server. The secret is the 32-byte Ed25519 private key seed (RFC 8032), encoded
  as unpadded standard base64 like the `m.cross_signing.*` secrets.
- Secret storage puts that key on every device that unlocks it, but two links signed at the same height are a burn
  (§4.2). Exactly one device at a time signs links; the others hold the key only as a backup. Before signing a link, a
  client MUST re-read `m.principal.rotation_key` and MUST NOT sign if it differs from its local copy or if the chain the
  custodian holds is past its own tip. After signing, it MUST write the next rotation key to secret storage before
  submitting the link.

#### Homeserver API contract

This collects what a custodian MUST do for a client using this room version. All endpoints are under
`/_matrix/client/unstable/tk.nutra.cygnus` and require an access token. The authenticated account maps to at most one
user principal.

<!-- markdownlint-disable MD013 -->

| Endpoint                    | Request                                                                                  | Response                                                      |
| --------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| `POST /principal`           | `master_key`, `next_commit`                                                              | `principal`, `links` (genesis only)                           |
| `POST /principal/import`    | `links`, `revoked_device_ids`                                                            | `principal`, `links` (the full chain the custodian now holds) |
| `GET /principal?user_id=…`  | —                                                                                        | `principal`                                                   |
| `GET /tip_bundle/{room_id}` | —                                                                                        | the bundle defined above                                      |
| `POST /event_draft`         | `type`, `content`, `transaction_id`, `device_certificate`; `room_id`, `state_key`, `via` | `event` (an event signing object)                             |
| `PUT /send_signed/{txn_id}` | `event`                                                                                  | `event_id`                                                    |

<!-- markdownlint-enable MD013 -->

Servers advertise all of these together through `unstable_features` (see Stable and unstable identifiers); a client MUST
NOT assume a partial implementation.

**`POST /principal`.** The server builds a user genesis link with the supplied `master_key` and `next_commit`, its own
principal as `custodian`, and the account's Matrix user ID as `display_user_id`. It MUST refuse (`M_FORBIDDEN`) if the
account already has a principal, and MUST refuse a `master_key` that is not the account's published cross-signing master
key, since §5.2.1 binds the two. It never receives a rotation key.

**`POST /principal/import`.** The body carries user-signed links: either a complete chain from genesis, or links that
extend the chain the server already holds for this account. The server MUST verify the result under §2.5 and MUST check
that the tip names it as `custodian` and that its `display_user_id` is the authenticated account's user ID. Two cases
use this endpoint:

- _A move_ (§7): the tip changes `custodian` to this server. A client moving servers SHOULD send the complete chain,
  since the new server may never have seen it.
- _An advancement under the same custodian_: a rotation or a `display_user_id` rename. The client sends only the new
  links.

In both cases the server then sends an active `m.room.user_epoch` advancement (and, on a move, its own
`m.room.server_epoch` introduction) to every room version N room the principal is joined to. The rebinding join that §7
lists is a user-authored event and needs a device signature (§5.2.1), so the client sends it, per room, through
`event_draft` and `send_signed` once the import succeeds. The server MUST store `revoked_device_ids` as part of the
refusal list for `send_signed`. The call MUST be idempotent: resubmitting links the server already holds succeeds with
the same chain, because a client that lost the response has already destroyed the rotation key and can only resend.

**Device handoff on a move.** A move is normally driven from a session already authenticated on the destination server.
That session has its own Matrix device ID and device key, so before it signs anything through the new custodian the
client MUST certify the destination device under the same master key (§5.2.1) and store the resulting
`device_certificate`. The move link is signed with the current rotation key, by the old session or by the destination
once the key has been handed over. From the handoff until the import is confirmed, only the session that holds the key
for signing may use it, so the old session MUST stop signing when it hands the key over. After import, the old session
MUST destroy its copy of the rotation key, and the client MUST add the old device ID to `revoked_device_ids`, unless the
destination login reused that device ID with the same device key. In that case the certificate stays valid, the device
is still the active signer, and revoking its ID would refuse it permanently; it is the old custodian that is retired,
not the device. Secret storage is hosted by the old custodian, so the client MUST carry the rotation key and the
cross-signing private keys, or a client-local equivalent, to the destination session; it cannot assume the new server
can read the old account's secret storage.

Publishing the carried cross-signing keys replaces the destination account's keys, so the destination client MUST finish
every local check first: the chain verifies, the carried rotation seed opens the commitment in the signed move link, the
carried master key matches the principal's `master_key`, and any identity or rotation key the destination already holds
is compatible. Only then does it publish. The upload needs user-interactive authentication only if the server asks for
it; a client prompts for a password when challenged, not beforehand.

A client MUST persist each signed event it submits for a rebinding join or a leave, together with its `transaction_id`,
before the first attempt, and resend that same event and ID on every retry. It MUST NOT derive the `transaction_id` from
state that changes between attempts, such as the chain height, because a rotation would then sign a second, different
event.

**`GET /principal`.** Returns the principal for a local or remote Matrix user ID, using the federation lookup (§8) for
remote users, and `M_NOT_FOUND` if the user has none. The client MUST check that the value is a canonical principal.

**`POST /event_draft`.** The server returns, without storing or sending anything the client has not signed:

- `sender` set to the account's principal;
- the requested `type`, `state_key`, `content` and `device_certificate`, unchanged;
- `room_id`, `prev_events`, `auth_events`, `depth`, `origin_server_ts` and `hashes` chosen by the server, with
  `prev_events` including the device floor when the server knows it;
- no `event_id`, `signatures` or `unsigned`.

For `m.room.create` the server fills in `content.creator_links.server` with its own chain from genesis and leaves the
rest of the content as requested. It MUST NOT add or change any other content field; the client rejects a draft whose
content differs from its request.

For an `m.room.member` join, `event_draft` is valid for a room the user has not joined; it is the client-server step
that starts §7's join. The server builds the epoch events §7 lists that the room's state lacks (the user's introduction
or advancement, and its own), keeps them under that `transaction_id`, and returns a draft of the join that cites them in
`prev_events` and `auth_events`. They need no device signature (§5.2.1), so the client never builds them. If the server
has no joined user in the room, it first runs `make_join` against a resident server named in `via` (a list of server
names). `via` is REQUIRED unless the server already knows a resident server for the room from local state; a room
version 12 room ID does not name one. The client has no tip bundle for a room it has not joined, so it checks such a
draft only against its request and its device certificate; there is no device floor yet.

`event_draft` is also valid for a leave sent while the user is `invite` or `knock` in a room the server has no joined
user in, such as rejecting an invite. The server runs the federation leave handshake against a resident server chosen as
for a join, builds the same sender epoch events if the room lacks them, keeps them under the transaction ID, and returns
a leave draft. On `send_signed` it sends those epoch events and then the signed leave through the federation leave
handshake. The client sends the leave through `event_draft` and `send_signed`; it never uses the plain `/leave`.

The plain Matrix `/join`, `/invite`, `/leave`, `/kick` and `/ban` endpoints cannot produce a device-signed membership
event. For room version N rooms the server MUST refuse them (`M_FORBIDDEN`) rather than send a custodian-only event.

**`PUT /send_signed/{txn_id}`.** The server verifies and authorizes as specified under _Sending_, adds its custodian
signature, persists the event, federates it, and returns the event ID the client computes from the signed event. In
addition:

- After it accepts an `m.room.create`, and before it returns, the server MUST send the creator's `m.room.user_epoch`
  introduction and its own `m.room.server_epoch` introduction (and advancements for either chain past genesis), in the
  order of §5.6. They carry no device signature (§5.2.1), so the client cannot send them, and the creator's next
  `event_draft` (the join) cites them.
- For a join that `event_draft` prepared, the server sends the epoch events it kept, in §7's order, and then the signed
  join: locally, or through `send_join` when it ran `make_join`. It returns only once the join is accepted. If the
  draft's epoch events are gone (expired, or another transaction already sent them), it MUST refuse with
  `TK_NUTRA_CYGNUS_STALE` so the client drafts again.
- Retries follow _Sending_: the same `transaction_id` and the same event return the same `event_id`.

**Errors.** Rejections use the standard error format so that a client can tell a definite rejection (discard the signed
event and draft again) from a transport failure (resend the same event):

<!-- markdownlint-disable MD013 -->

| Condition                                                    | Status | `errcode`                                  |
| ------------------------------------------------------------ | ------ | ------------------------------------------ |
| No principal for this account                                | 404    | `M_NOT_FOUND`                              |
| Device revoked, certificate or signature invalid             | 403    | `M_FORBIDDEN`                              |
| Event not authorized at its `prev_events`                    | 403    | `M_FORBIDDEN`                              |
| Stale placement or `origin_server_ts` outside the skew bound | 409    | `TK_NUTRA_CYGNUS_STALE`, with `tip_bundle` |
| Transaction ID reused with different signed material         | 409    | `TK_NUTRA_CYGNUS_TXN_CONFLICT`             |
| Links do not verify, or do not name this server              | 400    | `M_INVALID_PARAM`                          |

<!-- markdownlint-enable MD013 -->

**`/sync`.** In room version N rooms, the server includes the members' `m.room.user_epoch` state, so a client can render
`display_user_id`, and sets `unsigned["tk.nutra.cygnus.name_verified"]` on those events per §8.

**Secret storage and devices.** The server needs no endpoint of its own for `m.principal.rotation_key`: it is ordinary
secret-storage account data. Device revocation is the existing device-management API (`DELETE /devices/{id}`); a deleted
device ID joins the refusal list for `send_signed`.

### 10. DMLS extension

A Cygnus room MAY opt into DMLS group encryption by carrying a `tk.nutra.cygnus.dmls` object in `m.room.create` content:

```json
{
  "tk.nutra.cygnus.dmls": {
    "version": 1,
    "ciphersuite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
  }
}
```

When the object is present with a supported version, DMLS replaces Megolm/Olm for that room. A Cygnus room without the
object keeps the legacy Matrix E2EE path. A client MUST NOT fall back to Megolm when the room advertises a DMLS version
it does not support. `m.room.create` content already survives redaction, so §4.3 covers the object.

DMLS adds no rule to this document. Principals, links, epoch events, event signatures, and `m.room.device_root` are
unchanged, and DMLS relies on them. Event types, payload schemas, ordering, authorization, and redaction for `m.dmls.*`
and the `tk.nutra.cygnus.dmls.v1` algorithm are defined in [MSC00FD](00FD-dmls-matrix-transport.md). In particular, the
content of `m.dmls.commit`, `m.dmls.merge`, `m.dmls.key_package`, `m.dmls.external_commit`, and `m.dmls.reboot` MUST
survive redaction; `m.room.encrypted` application ciphertext MAY be redacted.

#### 10.1 Identity registry and joining

DMLS needs the verified identity state of every principal in the MLS ratchet tree at a branch, not only the sender's.
`auth_events` deliberately carries only the sender's identity state (§5.1), so a joiner obtains a **registry** for a
branch $B$ out of band. For every principal visible in the resulting tree, the registry states the principal's active
user epoch and device-root tips.

A client MAY fetch those events from the tip bundle:

```http
GET /_matrix/client/unstable/tk.nutra.cygnus/tip_bundle/{room_id}?principals=…&at=…
```

The response MUST contain each requested principal's identity events in full, so the client verifies them rather than
trusting the server's selection. The client MUST verify every event ID, every device signature, each user epoch's link
chain from the principal's genesis, and each device root's `master_signature` (§Open Problem 3). It MUST accept an
identity event only when that event is in $B$'s causal past. If two same-`(user_epoch_height, generation)` roots are
both ancestors, it retains both so the resolution rule can freeze at the last unambiguous root; it MUST NOT choose by
`event_id`.

The registry scope is therefore **state at $B$**, not the requested branch's `auth_events` closure. A missing or later
identity event is a deferral, never a reason to fall back to current room tips: catch-up must validate an old commit
against the state that commit saw. When a commit has aged out of the live tip bundle, the client fetches a branch-scoped
bundle rather than the latest tips.

A new device root supersedes certificates issued under older roots; certificates are retained so a merge can still
recognise and remove a rotated device. The client's own revoked-device list is unioned with the roots' implications and
MUST NOT be replaced by an empty statement.

v1 carries no registry digest. A commit or merge MAY carry an optional `registry_digest` (BLAKE3 over the canonical
sorted `(principal, identity_tip_event_id, device_root_tip_ids)`, where `identity_tip_event_id` is the principal's
current `create`, epoch, or `burn` chain tip; event IDs enter the encoding as their raw 32-byte reference hash without
the `$` sigil, as 43-character unpadded base64url, and the digest is serialized the same way), and a client that sees
one MUST verify it against the registry it built. It is reserved until the server endpoint above ships; v1 relies on
authenticated tip-bundle delivery and monotonic device-root resolution, and a missing `registry_digest` is not an error.

## Potential issues

- **Clients must support the room version.** Rooms of version N show principals where user IDs used to be, so clients
  need the rendering changes in §9. Any proposal that changes `sender` has this cost.
- **Rotation fan-out.** One state event per room per rotation. Cheap for users, noticeable for very large servers.
  Rotations should be rare by design.
- **Custodial accounts.** They can move only with their server's cooperation. A user who loses the rotation key keeps a
  working account but cannot move it unilaterally.
- **Per-room outcomes.** Freezes and burns apply room by room. An equivocating principal stays usable in rooms where
  nobody has seen both branches.
- **Display names still lean on DNS.** Verification through DNS (§8) remains. It is outside the auth path, but it is
  required before display.
- **Domain takeover and name-based ACLs.** If a name verifies for a new principal, the old principal's binding becomes
  _contested_ and stops matching a name-based `allow`. The old server keeps its principal and memberships, but a room
  that admitted it by name must re-admit it by principal or by its new name. In the other direction, a name-based
  `allow` admits whoever currently controls DNS and TLS for that name, so rooms that need continuity across a change of
  domain control need principal entries.
- **Formerly verified has no timeout.** A lookup failure does not revoke an already-verified pair, so a
  `(server_name, principal)` that once verified stays eligible for that principal indefinitely while the name is
  unreachable. This is deliberate: it avoids a clock and prevents a DNS flap from evicting a live server. The cost is
  that a permanently dead name stays allow-listed until a room removes the entry or the name verifies for a different
  principal (_contested_). A one-shot takeover that verifies for a new principal and is followed by a domain outage
  leaves that claimant _formerly verified_ and eligible for name-based `allow` until a later successful lookup. Retrying
  names with _formerly verified_ or _contested_ pairs is the recovery mechanism, but gives no fixed recovery deadline.
- **Moderation shifts.**
  - Bans follow a user across servers, which is stronger than today.
  - A fresh principal costs what a fresh account costs today.
  - In public rooms, a user who rebinds away from an ACL-denied server keeps their membership and power level. This is
    deliberate: the room banned the infrastructure, not the person. Moderators who disagree demote or ban the principal.
- **Larger auth chains and joins.** Every event cites two more auth events. A server's first join to a room takes up to
  five events (§7), and the server's chain appears twice in it: once as `signer_links` and once as state.
- **Upgrades.** Upgrading an existing room to version N requires every member to have a principal. The upgrade path is
  not specified here.

## Alternatives

<!-- markdownlint-disable MD013 -->

| Alternative                                                                                   | Why it is not used                                                                                                                                                                                                                                                                                 |
| --------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DNS-attested recovery: a domain owner may extend a chain whose key was lost, after a timelock | Brings back the domain-takeover trust the design exists to remove. A dead server is exactly the case where nobody contests the timelock.                                                                                                                                                           |
| Merkle Mountain Range over links, with taint flags                                            | Proves that intermediate links were committed to, not that they were valid; the tip signer builds the whole tree. A plain chain is short enough to check link by link.                                                                                                                             |
| Online keys may sign routine rotations                                                        | A stolen online key could then rotate, move or burn the identity.                                                                                                                                                                                                                                  |
| Custodian-only signatures for user events                                                     | Let a rogue custodian invent arbitrary user events. This room version requires a certified, non-escrowed device co-signature; clients, bridges and automation must support it.                                                                                                                     |
| Device signature over the custodian signature, not the shared envelope                        | The device already signs every envelope field, so covering the custodian signature protects no field the custodian could change. It would also force the custodian to sign first, which brings back the draft round trip that client-built events (§9) remove. Placement and replay are unchanged. |
| Custodian-proposed drafts as the only signing flow                                            | The custodian then chooses the tip the device signs, and every send costs an extra round trip. Kept only as assisted mode for clients that cannot resolve room state.                                                                                                                              |
| Reusing Matrix cross-signing signatures for the device certificate                            | The `DeviceKeys` object embeds `user_id`, and a user's `display_user_id` changes when they move. Signatures over the old ID stop matching, breaking the continuity the master key exists to provide. It is also larger, and repeated on every event.                                               |
| Hash principals everywhere, including the client-server API and server names                  | User IDs are global across room versions; changing them breaks every client, bridge, mention and link.                                                                                                                                                                                             |
| Proof-of-work on links                                                                        | A floor high enough to slow mass creation excludes small hardware; one low enough for small hardware stops nobody.                                                                                                                                                                                 |
| Pass 0 that tests staleness against the highest height and tie-breaks forks by digest         | A holder of one stolen rotation key wins permanently (Appendix B, T2).                                                                                                                                                                                                                             |
| Burns that need only a parent at the right height                                             | A holder of a consumed key builds a private chain and forks it to kill the identity (Appendix B, T3).                                                                                                                                                                                              |
| Witnesses that receipt each link, as in KERI                                                  | Would close the lagging-room window (Security considerations). Left for a follow-up because it adds infrastructure outside the DAG.                                                                                                                                                                |
| Multi-link first introductions                                                                | Two concurrent introductions that fork share no event, so the fork resolves to nothing and no burn can anchor (Appendix B, T6).                                                                                                                                                                    |
| Epoch events signed only by the principal or its custodian                                    | Leaves a stale room stuck with whatever was replayed into it until the principal itself shows up (Appendix B, P4).                                                                                                                                                                                 |

<!-- markdownlint-enable MD013 -->

### Future work: authenticated chain acceleration

This version verifies each supplied chain slice link by link. An MMR inclusion proof or an unsigned jump pointer alone
cannot replace that validation: it proves commitment to links, not that each intermediate pre-rotation commitment and
signature was valid. A future succinct proof could permit fast-forwarding only if it proves every transition and binds
the resulting accumulator root to the exact validated links and any derived taint data.

A signed skip attestation would instead define a checkpoint trust model: it says that an authorized key holder endorses
the jump, but does not independently prove the intermediate transitions. The designated rotation key is restricted to
signing its link, so reusing it for skip attestations is outside this proposal; a separate skip key would require new
authorization rules.

Local storage compaction after a server has verified a chain prefix may be possible without changing link cryptography.
The server seal is per signer, so it only constrains that server's old-height events; it is not a room-wide fork
barrier. A later-joining server would still need the old links or a defined checkpoint bundle and validation rule. These
storage and proof mechanisms are out of scope for this version; the linear `verify_slice` behavior remains the baseline
(see Appendix D for the reasons).

[MSC2787](https://github.com/matrix-org/matrix-spec-proposals/pull/2787) and
[MSC1228](https://github.com/matrix-org/matrix-spec-proposals/pull/1228) pursue related goals. This proposal differs in
keeping server-signed events and human-readable IDs outside the room's internal representation.

### Future work: independent confirmation

A client that holds the room DAG and its epoch tips still receives both from its custodian, so a lagging or lying
custodian can hide a fork or serve a stale tip (G2, open problem 1). A client MAY cross-check a tip, extremity or event
ID at a large gap boundary with a small, configurable set of other servers that are joined to the same room,
independently operated, and not the sender's custodian. Two or three independent answers are worth having; a larger
number adds little, because a shared operator or upstream defeats any count. The protocol fixes no number, and
disagreement is a signal to refetch, relay the newer chain (§7) or submit a burn, not a vote.

Any such check is advisory. A second server confirms only what it holds; it does not prove that history is complete or
canonical, and its answer cannot change event authorization, state resolution or the custodian-signature rules of §5.2.
Bulk gap repair stays a server concern (MSC00DB, MSC0501): the client verifies the events and commitments it receives
rather than trusting the source that returned them.

Confirming that an event reached the room's servers is a different guarantee and needs its own receipt or query
protocol, which this version does not define. Sending a copy of a signed event to another server cannot establish
delivery: the custodian signature is still required (§5.2), and only a query or receipt from the destination can show
that the right servers hold it.

### Future work: post-quantum signature algorithms

Candidates for registry entries are ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), which are standardized, and possibly
FN-DSA (Falcon) or MAYO. None is registered, because none has a verification rule, length and key ID prefix written down
here. SLH-DSA signatures (about 8 to 17 KB) suit rare link signatures, not per-event signing; ML-DSA and FN-DSA are the
plausible event-signing candidates. Falcon's floating-point signing is hard to implement safely. MAYO is not yet
standardized. The earlier WOTS+ experiment in `cygnus-core` (`res/wots-evaluation.md`) is relevant to the hash-based
option.

### Future work: verified pruning checkpoints

State resolution (§6) needs the state at every predecessor of an event. A server missing one `prev_events` entry cannot
compute the state at that event, and this version keeps that rule. A Merkle inclusion proof does not change it: it shows
that events or commitments belong to a committed structure, not what state a missing predecessor had.

A later version could let a server delete old events and keep resolving, by retaining a proof that ties a checkpoint to
the room's create event and covers:

1. a boundary that partitions the room's events into a pruned set (the deletion candidates and everything they alone
   justify) and a retained set, stated as an explicit relation, such as an antichain of retained events that every
   pruned event is an ancestor of;
2. the transitive auth-chain closure of the candidates; and
3. a state commitment equal to the resolved state at that boundary, derivable from retained signed data rather than
   asserted by the server.

Resolution could then start from the committed state for every predecessor on the pruned side. The boundary MUST cover
every missing predecessor, and the proof MUST identify which predecessor states it covers for the event being resolved
and show how they combine into the committed state. Matching the known state of a single predecessor is not enough,
because the state at an event is the resolution of all of its predecessors.

The verification and trust model is the open part. "Derivable from retained signed data" needs a defined procedure: what
a verifier recomputes, which signatures it checks, and why the result reflects the room's actual history. Binding the
checkpoint to the create event only fixes which room it belongs to; it is not itself the verification procedure. Until
that exists, nothing stops a server from presenting a forged checkpoint and rewriting history. The commitment is
described generically here; the chunk mechanism in MSC00DB could be reused if it fits. None of this is specified in this
version; the all-predecessors rule remains the baseline.

Hiding events from a local queue or search index is a different case from deleting them from the DAG, and is covered
separately in "Future work: pruning self-contained event sets" below.

### Future work: pruning self-contained event sets

A burst of spam, however it branches, is not shown to be isolated by its shape. A candidate set S is self-contained only
if all of the following hold in a stated view of the room:

1. no retained event references an event in S through `prev_events` or `auth_events`;
2. no event in S is in the auth chain of a retained event;
3. no event in S is an extremity, and none is needed as a current state event. If one is, the state it supplies must
   come from a retained snapshot or another retained state event, and the checkpoint must say which; and
4. every reference from S to outside S lands on an event that is retained or already known.

Condition 1 is a non-existence claim, so it holds only relative to a committed view. A server can check it against the
events it holds. For anyone else to rely on it, the checkpoint would need a completeness commitment, such as a referrer
index with non-inclusion proofs, and that is only as trustworthy as the checkpoint itself. No such proof can rule out a
later event citing an ID in S. A version that deletes events must therefore reject or soft-fail late events that cite
pruned IDs, or retain enough header data to handle the reference.

Excluding S from a local queue or search index needs none of this machinery. It is a local, advisory choice that changes
nothing about the DAG, and it can be undone. Deleting S from the DAG changes what other servers can verify, so it needs
the checkpoint above. Testing that removing S leaves the same resolved state is a useful check, not a proof. None of
this is specified in this version; the all-predecessors rule remains the baseline.

## Security considerations

**Determinism.** Nothing in event auth or state resolution reads a clock, DNS, or anything a server learned locally.
Name verification, ACLs at ingress and chain freshness checks affect only what a server displays, accepts from the
network, or chooses to send. Two servers holding the same DAG reach the same state.

**Stolen online key.** A thief cannot forge an ordinary user event with the custodian's online key alone; §5.2.1 also
requires the user's device key. The thief cannot rotate or move custody. They may still relay valid chain material, and
any joined member with valid fork evidence can submit a burn. A backdated user event also remains possible if the device
itself signs an event envelope whose references point to an old branch (open problem 2). A retired server key can still
be used to present a server prefix in a room that has never seen the newer tip (below).

If self-sealing rotation is adopted, a thief holding the current online key can also publish a seal before the honest
server does. The seal excludes that server's lower-height events outside its causal past, including user events it
countersigned. The epoch-height bound limits the damage to events outside the seal's causal past; such events may have
been signed earlier but not merged before sealing. The honest server can recover by publishing a conflicting seal at the
same height (which leaves the prior unambiguous seal active) or by rotating and sealing at a higher height. Operators
should seal promptly after rotation, preferably in the same transaction as their own epoch advancement where the event
rules permit it.

**Prefix replay.** Every prefix of a valid chain is itself a valid chain, so an introduction can carry a principal's
state as it was at some earlier height. That needs no rotation key at all, but device co-signing limits what the replay
can authorize:

- a former custodian can replay a moved user's old prefix and present the user under the former custodian; it cannot
  create ordinary user events without a signature from that user's certified device;
- a thief holding a server's retired online key can introduce the server at the height where that key was current. User
  events still require the user's device signature.

The stale prefix is accepted only in rooms with no epoch event for that principal; where the room knows a newer tip,
§5.2 rule 2 refuses the old key (Appendix B, P5). The defence is relaying. Any joined member can post the principal's
newer links, and from then on the replayed state no longer authorizes events (Appendix B, P4, P5). Device co-signing
prevents an old custodian or server-key thief from inventing ordinary user content, but it does not prevent stale
identity state from being introduced. Events validly sent before the relay stay valid where they sit.

For servers, the newer links can always be found, through the verified `server_name` (§8). For users, a room that only
knows the replaying custodian has no way to find the user's current one. That case stays open (open problem 1).

**Stolen unused rotation key.** The thief can extend the chain. If the operator also extends it, the room sees a fork:
it freezes, then burns. The identity is lost in every room that sees both branches. Rotation keys belong offline; a
threshold key whose group signature the §2.7 Ed25519 rule accepts fits without format changes. FROST(Ed25519, SHA-512,
[RFC 9591](https://www.rfc-editor.org/rfc/rfc9591)) produces RFC 8032 signatures, which ZIP-215 also accepts; the test
vectors do not yet exercise a threshold-produced signature.

**Algorithm compromise and partial post-quantum protection.** Only Ed25519 is registered (§2.7), so nothing here defends
against a break of Ed25519 until a room version registers another algorithm. When one is registered, a principal can
rotate onto it with an ordinary link. That protects link authority and, if the server also changes `online_alg`, event
signatures. It does not make a user identity post-quantum while the cross-signing master key and device keys remain
Ed25519, because those keys still authorize user events (§5.2.1). Pre-rotation helps only partly: a committed key is a
hash until its link is published, but the online key is public from genesis. A downgrade floor is not defined because
the registry holds one algorithm; the room version, not a per-room setting, fixes the allowed set, so no policy change
can make an old principal unverifiable. A registry with several entries will need a security ordering for any such
floor, and larger signatures will need a per-algorithm slice bound, since the 65536-byte PDU limit (§4.1) caps how many
links of a large-signature algorithm fit in one event.

**Consumed rotation keys.** Revealing $K_{\text{rot},h}$ does not destroy it. Anyone who ever held it, such as an
ex-custodian or a leaked backup, can sign a different link at height $h$ forever. Defences:

- such keys MUST be destroyed;
- client-supplied commitments mean custodians never hold user rotation keys to begin with;
- burns below a room's tip are stale (§5.4);
- staleness is measured from the divergence point, which cannot be inflated (§6.1);
- rotations are pushed to every room (§7).

What remains is a room that is still behind: one that has not yet received the link after $h$. There, the holder of
$K_{\text{rot},h+1}$ can extend the chain first and impersonate the principal until the honest chain arrives. The room
then sees a fork, freezes and burns. The attacker can kill the identity in that room but cannot keep it. Closing this
window needs witnesses (open problem 1).

**Custodians.** A custodian can refuse service and controls the chain for users whose rotation key it holds. For
ordinary events, it cannot forge user authorship without the non-escrowed device key. It supplies the device's view, so
it can serve a stale tip or censor the event entirely; it cannot choose the tip the device signs when the device builds
its own envelope (§5.2.1). A custodian holding the rotation key can also advance the user chain to a cooperating
custodian; the old membership then requires a device-signed rebind. This can strand the user in a room, but does not let
the new custodian forge user events. After a user moves, the old custodian's conflicted events fail (§6); events already
accepted stay. While a key is frozen, authority sits with the custodian of the frozen epoch, which may be the party that
caused the fork. That window lasts until a burn lands; sending one is mandatory.

**Device-key compromise.** A compromised device key can produce a valid device signature for as long as its certificate
remains valid, but an accepted event also needs a signature from the custodian named in the room's user epoch for the
sender. Relaying alone is not enough: §5.2 accepts no other server's signature. The exposure is therefore a compromised
device plus a custodian that will sign: a colluding custodian, a former custodian replaying an old prefix into a room
that has not seen the move (open problem 1), or a thief who also holds the rotation key. With an honest current
custodian, the device can post nowhere that the room is current.

Device certificates are self-contained and this room version defines no device-key revocation event, so a compromised
device key cannot be invalidated within an existing principal. A custodian MUST keep the set of device IDs its user has
revoked and refuse to sign for them; that closes the case for rooms whose state names that custodian, but it is a local
control, not a room-level revocation. It does not help in a lagging room, with a former custodian, or after a move to a
server with no record of the revocation. Preventing the remainder requires creating a new principal and migrating, which
loses identity continuity. Because the master key is immutable in room version N, this proposal also does not define
master-key recovery; a user who loses or compromises the master key must create a new principal. The custodian cannot
replace the master key on its own. This is a limit of a stateless, self-certifying design, not an oversight: revocation
needs a key-rotation rule that a custodian holding only $K_{\text{rot}}$ cannot invoke, and this room version does not
specify one. Open Problem 3 sets out the shape such a rule would need.

The master, self-signing and device private keys MUST NOT be held or escrowed by the custodian. That is a requirement on
conforming implementations, not a property other servers can verify: a custodian that generates its users' device keys,
or serves their client code, offers no protection against itself. The guarantee applies to users whose client and keys
are outside the custodian's control.

**Display spoofing.** A principal can claim any `server_name` in its own chain. Clients see a name as verified only
after §8 verification, and colliding display IDs must be told apart.

**Spam.** Epoch events with no membership are limited to senders who could join or knock anyway (§5.3 rule 3). The cost
of a junk epoch event is the cost of a junk join today. Relays require a joined sender.

## Open problems

1. **Rooms that are behind and the burn-DoS griefing lever.**
   - _Trust boundary:_ The custodian holds $K_{\text{rot}}$ for custodial users and can fork or advance their chains at
     will. Device co-signing prevents it from inventing ordinary user events only when the user's master, self-signing
     and device private keys remain outside the custodian's control. It also supplies the device's view of the room, so
     it can censor events and serve a stale tip, but it no longer chooses the tip when the device builds its own
     envelope (§5.2.1).
   - _Scope of the DAG:_ The room DAG acts as a ledger/witness only within rooms that have already received the honest
     chain. Two servers or rooms that share no common room can be presented with divergent chains without detecting
     equivocation until a common room or relay bridges them.
   - _Burn DoS griefing cost:_ While an attacker holding a consumed rotation key cannot permanently take over an
     identity, they can present a forged branch to lagging rooms or force an equivocation. When the honest chain
     arrives, Pass 0 freezes and accepts a tip-anchored burn. This hands any holder of a consumed rotation key (or rogue
     ex-custodian) an irreversible denial-of-service lever to burn the victim's identity in every room they can reach.
     Closing this requires a first-seen witness network or a breach-recovery mechanism.
2. **Retired-key branches and event placement.** A retired online key alone cannot forge an ordinary user event: §5.2.1
   also requires a certified device signature. Since the device builds its own envelope (§5.2.1, §9), the custodian no
   longer picks the tip the device signs, but it still supplies the device's view of the room and can serve a stale one,
   and a genuine event signed before a partition can be withheld and replayed later. Both yield validly signed
   historical branches. Telling a deliberately stale placement from a legitimately delayed event requires a breach
   boundary or room-checkpoint rule in state resolution; that rule would trade away some late events. G1 records this
   remaining placement gap.

   **Per-signer event chains (candidate).** Give each signer a linear chain of the events it signs in a room: a
   per-device chain for each `(user, device_id)`, and a per-server chain covering every event that server signs,
   including custodian signatures on user-authored events. Every event cites the signer's previous event in that room,
   and the signature covers the pointer. This preserves that signer's causal order and turns two events citing the same
   predecessor into in-DAG fork evidence, but only when both successors are observed.

   Two narrower properties follow, both conditional:
   - **Device floor.** Once the device's head descends from a room event that establishes the newer epoch, every later
     event it signs cites that head, so a custodian cannot steer it back below the epoch. A device that has not observed
     or anchored that epoch can still be shown a stale tip.
   - **Server rotation boundary.** If the advancing epoch event commits to the server's per-room signer-chain head, an
     event the server signs later with the retired key must either fork that chain below the head or descend from the
     rotation. Events it signs on behalf of users count here: the chain is over signatures, not senders. The first case
     is equivocation evidence; the second is the ancestry rule. Neither is automatic: the epoch event must carry the
     head, and room auth must require later events to descend from the rotation.

   **Self-sealing rotation (`m.room.server_seal`).** A separate state event keeps epoch relay and sealing orthogonal: a
   later relayed advancement of `m.room.server_epoch` does not replace it. `m.room.server_seal` has `state_key` set to
   the server principal and content `{sealed_height, previous_seal}`. `previous_seal` is advisory; resolution uses
   ancestry, not an exact predecessor pointer. Only the subject server may send it, and it MUST be signed under that
   server's active `m.room.server_epoch` at a height at least `sealed_height`; a retired key at a lower height cannot
   forge a higher seal. Like a self-sent `m.room.server_epoch` (§5.3 rule 2), its `sender` has an active
   `m.room.user_epoch` in `auth_events` naming `state_key` as custodian, its `auth_events` holds `sender` with
   membership `join`, and it is exempt from §5.2.1 device co-signing. Each seal after height 1 MUST descend from a lower
   seal of the same server, and its `sealed_height` MUST be greater than that lower seal's. Pass 0 resolves seals
   top-down by the highest `sealed_height` with exactly one valid seal. If two or more distinct valid seals share a
   height, that height is equivocation and Pass 0 falls back to the highest unambiguous valid seal that is an ancestor
   of every conflicting seal at that height, mirroring Pass 0's common-ancestor freeze. A conflict taints nothing: the
   winning seal's ancestry alone decides which lower-height server events survive. Because a higher `sealed_height`
   requires an online key from a higher epoch authorized by $K_{\text{rot}}$, a retired key at a lower height cannot
   override or invalidate a higher seal by inserting a seal on an old branch, and a conflicting sibling leaves the
   earlier seal in effect without deleting honest history. Never choose by `event_id`; a retransmission of the same
   event is a duplicate, not a conflict. An event signed by the server at height `j` fails authorization, at receipt and
   in iterative auth, if the resolved seal has `sealed_height > j` and the event is not an ancestor of that seal. Before
   publishing a seal, the server MUST persist its old-height sends and choose `prev_events` so every event it signed in
   the room is an ancestor, merging forward extremities first. The cost falls only on that server's own unmerged events.
   Rooms without the seal still accept the old height, and the rule proves inclusion in the seal's causal past, not
   signing time. The graph predicates are prototyped in `pid_cutover.py`; that script is not room-version authorization.

   A fork proves equivocation when both successors are observed; it does not decide which branch survives. The room
   still has to choose, and one choice is to tombstone that `(principal, device_id)` and drop both successors, which
   costs the honest branch's event and does not help against a stolen device used alone. Withholding a whole chain and
   delivering it later still gives no first-seen time. G6 records the fork and the control; it is not specified here.

3. **Device revocation and key recovery.** A device certificate has no expiry and room version N defines no revocation
   event, so a compromised device key can produce a valid user signature for the life of the principal, and that
   signature counts wherever the custodian named in the room's user epoch will sign for it. The master key is equally
   fixed, and a user who loses it cannot rotate it within the principal. A fix has to let the user revoke a device
   without letting a custodian that holds only $K_{\text{rot}}$ substitute keys of its own. Master-key loss is the
   stricter case: the only rule that helps a user who has lost the key is one that does not need it. Such a rule is
   available to whoever holds the rotation key, which for a custodial account is the custodian, and it would also need a
   genesis flag saying the user holds the rotation key, which other servers cannot verify. Requiring both signatures
   therefore leaves outright master-key loss with a new principal. Theft where the user still has a copy is covered: the
   user holds both keys, the thief only one.

   One shape that meets the device-revocation constraint:
   - commit the active self-signing key in every user link, not only in the event certificate;
   - allow a successor link to change the self-signing key, or the master key, only when it carries both the ordinary
     rotation signature and a co-signature by the parent master key over the new body. Neither signature alone suffices,
     and there is no genesis flag that lets either key act alone;
   - require each certificate's `self_signing_key` to equal the tip's committed key, so rotating it invalidates every
     certificate issued under the old one and the user re-certifies the devices they still hold.

   Rotating the committed self-signing key stops the compromised device at any tip that has seen the new user epoch. It
   does not stop a historical branch whose `auth_events` cites the pre-rotation epoch; that is the placement problem of
   Open Problem 2 (G1), not a key-rotation problem. Because the link then commits the self-signing key, an event no
   longer needs the master-to-self-signing half of the certificate, which removes roughly 100 bytes per event.

   This changes the user-link body and trailer and needs its own vectors. It preserves the property that matters: a
   custodian holding only $K_{\text{rot}}$ cannot rotate either key, because it cannot produce the parent-master-key
   co-signature; a user holding only the master key cannot either, because it cannot produce the rotation signature.
   Device compromise and self-signing rotation are recoverable by a user who holds both. A custodial user needs the
   custodian's cooperation to rotate, because the custodian holds $K_{\text{rot}}$; that is the custody tradeoff, not a
   new lock. Rotating the master key also breaks cross-signing continuity, because peers that verified the old key must
   verify the new one. Rotating only the self-signing key avoids that.

   **Separate device-root state, without changing the link.** Put `m.room.device_root` in the room, with `state_key` set
   to the user principal and content
   `{self_signing_key, user_epoch_height, generation, previous_root, master_signature}`. The master signature MUST
   verify under the link's master key with the ZIP-215 rules over the bytes `matrix-cygnus-device-root-v1\0` followed by
   the canonical JSON object

   <!-- markdownlint-disable MD013 -->

   ```json
   {"generation": generation, "previous_root": previous_root, "principal": state_key,
    "self_signing_key": self_signing_key, "user_epoch_height": user_epoch_height}
   ```

   <!-- markdownlint-enable MD013 -->

   with `previous_root` set to `null` when absent. The numbers use canonical JSON integer spelling, and the statement
   MUST NOT contain any other field. A verifier MUST reject `generation: 0` and a `previous_root` that is not a
   canonical `$`-prefixed event ID. Including `principal` prevents replaying one user's signature for another. Only the
   principal publishes its own root: `sender` MUST equal `state_key`. A relayed root is rejected, because the signed
   statement binds neither sender nor room, so a third party could copy a valid root into a new PDU or another room and
   force a root conflict. Relaying remains available for `m.room.user_epoch` (§5.3), whose link chain authenticates
   itself. Within a fixed `user_epoch_height`, `generation` starts at 1 and MUST advance by exactly one, and
   `previous_root` MUST name the event being replaced, which must also be in the new root's ancestry. Device roots
   resolve top-down by `user_epoch_height`, then by generation. At the highest epoch height with roots, generation `1`
   must be unambiguous; each later generation must be the unique `+ 1` successor of the last unambiguous root. A
   conflict at generation `g` falls back to the highest unambiguous root that is an ancestor of every conflicting
   candidate, so a conflict at $(h', 1)$ falls back to the common ancestor root rather than a late insertion on an old
   branch, and does not taint room events. Never choose by `event_id`.

   When `m.room.user_epoch` advances to a higher height $h'$ (a link advance signed with $K_{\text{rot}}$), the first
   root at $(h', 1)$ may name the last unambiguous root from a lower height, or `null` if there is none; that is the
   re-anchor. At auth time, a root's `user_epoch_height` MUST equal the sender's `m.room.user_epoch` height in
   `auth_events`. The resolver considers the highest `user_epoch_height` at or below the room's resolved height first,
   so a late root inserted on an old branch at a lower epoch cannot invalidate a re-anchor at $h'$. A user may first
   publish a root at genesis height `0`, or at any later resolved height; the first root at that height has
   `generation: 1`.

   A same-generation conflict therefore freezes the device root at the last unambiguous root. Because `generation`
   advances by exactly one, a new root cannot skip the conflicted generation. Recovery is a `m.room.user_epoch` advance
   to a higher `user_epoch_height`, signed with $K_{\text{rot}}$: the first root at $(h', 1)$ re-anchors from the last
   unambiguous root. This recovers a client fault. If a thief still holds the master key, it can conflict again at the
   new $(h', 1)$; only rotating the master key in the link (the first design above, co-signed by $K_{\text{rot}}$ and
   the old master key) evicts it.

   The master key alone may authorize an ordinary update, because the custodian does not hold it. That covers device-key
   compromise, but not a stolen master key: a thief who holds it can sign generations too, and can keep conflicting to
   freeze the root. Surviving that case still requires $K_{\text{rot}}$ co-signing; the device root does not pretend the
   static master key identifies a winner. The epoch event's semantics are untouched. Device certificates must chain to
   the committed self-signing key. This revokes old certificates at the tip without touching §2, but still shares G1's
   stale-room limit: a branch that has not seen the update accepts the old certificate. The prototype's `resolve_root`
   encodes the top-down epoch order, the strict `+ 1` within an epoch, the freeze on a same-generation conflict, and the
   re-anchor after an epoch advance.

   The signed statement is deliberately room-independent, and a fresh $(h', 1)$ root may carry `previous_root: null`.
   That root therefore verifies in any room where the principal's active `user_epoch` height matches, so a principal
   that still controls its master key can publish it in a room that has not observed a later root. Advancing
   `user_epoch_height` is the cross-room revocation. Because the statement binds neither sender nor room, only the
   principal may publish the root; a third party cannot copy it into another PDU or room. Binding a root to one room
   would require a room identifier in the signed statement, which this version forbids because the statement MUST NOT
   contain fields beyond those above; that is a room-version change, not a client choice.

4. **Admission cost for new principals.** Sponsor attestations ("this server is vouched for by X") would give ACLs
   something better than names to match on. That is a separate proposal.
5. **Room upgrades from room version 12.** Upgrading an existing room requires all members to hold principals and server
   epochs. The baseline Automated Re-join Handshake (§7) costs at least $\approx 20,400$ state events for a room of
   10,000 members across 200 servers, creating federation burst bottlenecks and leaving members on offline or
   un-upgraded servers unmigrated. A seamless migration would require relaxing device co-signing for the transition, or
   a multi-sender attestation format that this room version does not define. Both change authorization, so neither is an
   optimization that can be layered on afterwards.

## Stable and unstable identifiers

<!-- markdownlint-disable MD013 -->

| Stable (room version N)                      | Unstable (Cygnus)                                                  |
| -------------------------------------------- | ------------------------------------------------------------------ |
| Room version `N`                             | `tk.nutra.cygnus.12`                                               |
| `m.room.server_epoch`                        | (same event type)                                                  |
| `m.room.user_epoch`                          | (same event type)                                                  |
| `creator_links` (in `m.room.create`)         | (same field)                                                       |
| (none)                                       | `tk.nutra.cygnus.dmls` (in `m.room.create`)                        |
| `custodian` (in `m.room.member`)             | (same field)                                                       |
| (none)                                       | `tk.nutra.cygnus.origin_link_chains` (transaction metadata)        |
| `/_matrix/{client,federation}/v1/principal…` | `/_matrix/{client,federation}/unstable/tk.nutra.cygnus/principal…` |
| `unsigned.name_verified`                     | `unsigned["tk.nutra.cygnus.name_verified"]`                        |
| Secret `m.principal.rotation_key`            | (same secret name)                                                 |

<!-- markdownlint-enable MD013 -->

The room-version identifier, HTTP endpoint prefix, feature flag, and namespaced `unsigned` marker differ between the
stable and unstable forms. The event types, other event fields, and secret name are unchanged.

Servers advertise support with `"tk.nutra.cygnus": true` in `unstable_features` of `GET /_matrix/federation/v1/version`.

## Dependencies

Builds on room version 12: [MSC4289](https://github.com/matrix-org/matrix-spec-proposals/pull/4289) (privileged
creators), [MSC4291](https://github.com/matrix-org/matrix-spec-proposals/pull/4291) (room IDs as create-event hashes)
and [MSC4297](https://github.com/matrix-org/matrix-spec-proposals/pull/4297) (state resolution v2.1).

## Appendix A: Test vectors

Generated by `pid_ref.py`. Keys come from 32-byte seeds of one repeated byte, so any Ed25519 library can reproduce them.
Domain tags include their trailing NUL byte. `pid_ref.py --appendix-a` prints sections A.1–A.4. Signed PDUs built from
these links are in Appendix C.

### A.1 Keys

<!-- markdownlint-disable MD013 -->

| Role                                    | Seed byte | Ed25519 public key                                                 |
| --------------------------------------- | --------- | ------------------------------------------------------------------ |
| Server A online key, height 0           | `01`      | `8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c` |
| Server A rotation key 1                 | `02`      | `8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394` |
| Server A online key, height 1           | `03`      | `ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1` |
| Server A rotation key 2                 | `04`      | `ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c` |
| Server B online key, height 0           | `11`      | `d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737` |
| Server B rotation key 1                 | `12`      | `204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c21` |
| Alice rotation key 1 (client-generated) | `21`      | `884b8857f4eaa1613c61504db34d4beaf346517a0e31de3cddd4d9b4201d9d0b` |
| Alice rotation key 2                    | `22`      | `a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0` |
| Alice cross-signing master key          | `2f`      | `6e32c19741f0af8260612ae99fd13d8a38944722e08964dd239738f552a6153b` |

<!-- markdownlint-enable MD013 -->

### A.2 Commitments

$C = \text{BLAKE3}(\texttt{"matrix-cygnus-rot-v1\textbackslash 0"} \parallel \texttt{sig\_alg} \parallel K)$, with
`sig_alg` = `01` for every key here.

<!-- markdownlint-disable MD013 -->

| Key                                     | $C$                                                                |
| --------------------------------------- | ------------------------------------------------------------------ |
| Server A rotation key 1                 | `1d56cbc7e4d70e654b76d9de60add6fa93cfe6779efb0793a57b686bfa750bf6` |
| Server A rotation key 2                 | `fa97e7c72be972c58e2f92f97c9fcd7cccb045c47f84ae0fe60185bc0c2bb93e` |
| Server B rotation key 1                 | `eedf029d6488221d2da0535de54349b97233e9093c36739b944f92fac8fb0b55` |
| Alice rotation key 1 (client-generated) | `6cdc781510a1b04e8f520733d5dfdc4ac3c37bb340ca19032e85a23e722fa81b` |
| Alice rotation key 2                    | `61536aead3fc3c27ae0d63c9bbad4fc7592c894cc171183505fb9748347a0bf9` |

<!-- markdownlint-enable MD013 -->

### A.3 Links

#### Server A genesis ($h = 0$)

```text
off   len  field            value
0000    1  version          01
0001    1  kind             01  (server)
0002   32  root             0000000000000000000000000000000000000000000000000000000000000000
0022    8  height           0000000000000000  (0)
002a   32  prev             0000000000000000000000000000000000000000000000000000000000000000
004a   32  next_commit      1d56cbc7e4d70e654b76d9de60add6fa93cfe6779efb0793a57b686bfa750bf6
006a    1  online_alg       01  (Ed25519)
006b   32  online_key       8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c
008b    2  name_len         0010  (16)
008d   16  server_name      "chat.example.org"
body length 157; trailer length 64
```

- Digest $D$: `c43f2f3d58a50fcff57282bea567aef7c3d006275baec1b52dae7ab8b90ad2da`
- Principal: `~xD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0to`
- Trailer (signature):
  `351c367d8c7ecf1ed30ef8f42dab0bae5022a977b06132330d4e1ad87378f8a157f80ef18731efea693946573ab812c03ab98eb3511ba8e5f41d8ae4aa32ea05`
- Full link, base64url:
  `AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAdVsvH5NcOZUt22d5grdb6k8_md577B5Ole2hr-nUL9gGKiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXAAQY2hhdC5leGFtcGxlLm9yZzUcNn2Mfs8e0w749C2rC65QIql3sGEyMw1OGthzePihV_gO8Ycx7-ppOUZXOrgSwDq5jrNRG6jl9B2K5Koy6gU`

#### Server A rotation ($h = 1$, new online key)

```text
off   len  field            value
0000    1  version          01
0001    1  kind             01  (server)
0002   32  root             c43f2f3d58a50fcff57282bea567aef7c3d006275baec1b52dae7ab8b90ad2da
0022    8  height           0000000000000001  (1)
002a   32  prev             c43f2f3d58a50fcff57282bea567aef7c3d006275baec1b52dae7ab8b90ad2da
004a   32  next_commit      fa97e7c72be972c58e2f92f97c9fcd7cccb045c47f84ae0fe60185bc0c2bb93e
006a    1  online_alg       01  (Ed25519)
006b   32  online_key       ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1
008b    2  name_len         0010  (16)
008d   16  server_name      "chat.example.org"
body length 157; trailer length 97
```

- Digest $D$: `58f7ce09bad46f84afe72538ad2d17f9e75f885b65438f91bf40df91fd19cc61`
- Trailer, `sig_alg`: `01` (Ed25519)
- Trailer, revealed key: `8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394`
- Trailer, signature:
  `db79f2902d1ed2ffd3f8c2199b333f7f95128d0bad517e31758c1fe487cc2a9e8489fe3272488d9e712afacea14e71e13e864fb6555429d40e1b25054e113a06`
- Full link, base64url:
  `AQHEPy89WKUPz_Vygr6lZ673w9AGJ1uuwbUtrnq4uQrS2gAAAAAAAAABxD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0tr6l-fHK-lyxY4vkvl8n818zLBFxH-Erg_mAYW8DCu5PgHtSSjGKNHCxurpAziQWZVhKVknOlxj-TY2wUYUrIc30QAQY2hhdC5leGFtcGxlLm9yZwGBOXcOqH0XX1ajVGbDTH7My42KkbTuN6Jd9g9bj8mzlNt58pAtHtL_0_jCGZszP3-VEo0LrVF-MXWMH-SHzCqehIn-MnJIjZ5xKvrOoU5x4T6GT7ZVVCnUDhslBU4ROgY`

#### Server B genesis ($h = 0$)

```text
off   len  field            value
0000    1  version          01
0001    1  kind             01  (server)
0002   32  root             0000000000000000000000000000000000000000000000000000000000000000
0022    8  height           0000000000000000  (0)
002a   32  prev             0000000000000000000000000000000000000000000000000000000000000000
004a   32  next_commit      eedf029d6488221d2da0535de54349b97233e9093c36739b944f92fac8fb0b55
006a    1  online_alg       01  (Ed25519)
006b   32  online_key       d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737
008b    2  name_len         0012  (18)
008d   18  server_name      "second.example.net"
body length 159; trailer length 64
```

- Digest $D$: `095e38c1a8ff3b9e0aa722c126ccf57109a756f10a768efb69cea405045cc3b3`
- Principal: `~CV44waj_O54KpyLBJsz1cQmnVvEKdo77ac6kBQRcw7M`
- Trailer (signature):
  `b3d53441d0bcdc6c44f3e382f8256ba3e1dd821303834a42bca0881fae3e2c1b3adf9cda2f1677bb0ff4f6ce4e7c16a95b8484b472ea0b125c963c99682e5701`
- Full link, base64url:
  `AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADu3wKdZIgiHS2gU13lQ0m5cjPpCTw2c5uUT5L6yPsLVQHQSrIydCu0qzoTaL1GFeTm0CJKtxoBa6-FIKMyyXeHNwASc2Vjb25kLmV4YW1wbGUubmV0s9U0QdC83GxE8-OC-CVro-HdghMDg0pCvKCIH64-LBs635zaLxZ3uw_09s5OfBapW4SEtHLqCxJcljyZaC5XAQ`

#### Alice genesis ($h = 0$, client-supplied commitment, custodian A)

```text
off   len  field            value
0000    1  version          01
0001    1  kind             02  (user)
0002   32  root             0000000000000000000000000000000000000000000000000000000000000000
0022    8  height           0000000000000000  (0)
002a   32  prev             0000000000000000000000000000000000000000000000000000000000000000
004a   32  next_commit      6cdc781510a1b04e8f520733d5dfdc4ac3c37bb340ca19032e85a23e722fa81b
006a   32  custodian        c43f2f3d58a50fcff57282bea567aef7c3d006275baec1b52dae7ab8b90ad2da
008a    1  msk_flag         01
008b   32  master_key       6e32c19741f0af8260612ae99fd13d8a38944722e08964dd239738f552a6153b
00ab    2  uid_len          0017  (23)
00ad   23  display_user_id  "@alice:chat.example.org"
body length 196; trailer length 0
```

- Digest $D$: `d7ed60acdca33fac62a28d685309112d37e27b329ba0cb95e5c8c2b80a24482e`
- Principal: `@1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC4`
- Trailer: none
- Full link, base64url:
  `AQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABs3HgVEKGwTo9SBzPV39xKw8N7s0DKGQMuhaI-ci-oG8Q_Lz1YpQ_P9XKCvqVnrvfD0AYnW67BtS2ueri5CtLaAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABdAYWxpY2U6Y2hhdC5leGFtcGxlLm9yZw`

#### Alice moves to server B ($h = 1$)

```text
off   len  field            value
0000    1  version          01
0001    1  kind             02  (user)
0002   32  root             d7ed60acdca33fac62a28d685309112d37e27b329ba0cb95e5c8c2b80a24482e
0022    8  height           0000000000000001  (1)
002a   32  prev             d7ed60acdca33fac62a28d685309112d37e27b329ba0cb95e5c8c2b80a24482e
004a   32  next_commit      61536aead3fc3c27ae0d63c9bbad4fc7592c894cc171183505fb9748347a0bf9
006a   32  custodian        095e38c1a8ff3b9e0aa722c126ccf57109a756f10a768efb69cea405045cc3b3
008a    1  msk_flag         01
008b   32  master_key       6e32c19741f0af8260612ae99fd13d8a38944722e08964dd239738f552a6153b
00ab    2  uid_len          0019  (25)
00ad   25  display_user_id  "@alice:second.example.net"
body length 198; trailer length 97
```

- Digest $D$: `50468b030d0c86cda81bb81d47852f99be424750a7e9f76e7b43a2eef53eeb8d`
- Trailer, `sig_alg`: `01` (Ed25519)
- Trailer, revealed key: `884b8857f4eaa1613c61504db34d4beaf346517a0e31de3cddd4d9b4201d9d0b`
- Trailer, signature:
  `71439781d1d59bfce5f72733bf87cbccd58975590b1a14d9edbdc134298ce669d1ff668fce2a3e3c2505d8c71df057318cf98f8fa2c0d2ac7f1c4432ebc67707`
- Full link, base64url:
  `AQLX7WCs3KM_rGKijWhTCREtN-J7Mpugy5XlyMK4CiRILgAAAAAAAAAB1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC5hU2rq0_w8J64NY8m7rU_HWSyJTMFxGDUF-5dINHoL-QleOMGo_zueCqciwSbM9XEJp1bxCnaO-2nOpAUEXMOzAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABlAYWxpY2U6c2Vjb25kLmV4YW1wbGUubmV0AYhLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LcUOXgdHVm_zl9yczv4fLzNWJdVkLGhTZ7b3BNCmM5mnR_2aPzio-PCUF2Mcd8FcxjPmPj6LA0qx_HEQy68Z3Bw`

### A.4 Burn branch

The second height-1 link in the §4.2 example, signed with Alice's rotation key 1 a second time. It commits to the key
with seed byte `23`.

#### Alice, conflicting $h = 1$

```text
off   len  field            value
0000    1  version          01
0001    1  kind             02  (user)
0002   32  root             d7ed60acdca33fac62a28d685309112d37e27b329ba0cb95e5c8c2b80a24482e
0022    8  height           0000000000000001  (1)
002a   32  prev             d7ed60acdca33fac62a28d685309112d37e27b329ba0cb95e5c8c2b80a24482e
004a   32  next_commit      da1b331d788d1fd8f0caf65545709079c548623725129df3c6af9ac88d4c8a4f
006a   32  custodian        c43f2f3d58a50fcff57282bea567aef7c3d006275baec1b52dae7ab8b90ad2da
008a    1  msk_flag         01
008b   32  master_key       6e32c19741f0af8260612ae99fd13d8a38944722e08964dd239738f552a6153b
00ab    2  uid_len          0017  (23)
00ad   23  display_user_id  "@alice:chat.example.org"
body length 196; trailer length 97
```

- Digest $D$: `e6ce7b8de2f9e6691f605b66b2d9eeca833041986ac92854b3c1c3ccebb28b1e`
- Trailer, `sig_alg`: `01` (Ed25519)
- Trailer, revealed key: `884b8857f4eaa1613c61504db34d4beaf346517a0e31de3cddd4d9b4201d9d0b`
- Trailer, signature:
  `7d8447aab50fdd5586a32d9ca338ead57121e5947674cffd0e30d6b25fb803ef7ae6bfe2e34ddbc307a7ed6d760edac5546d033835de83d32f97ce842dc4f30c`
- Full link, base64url:
  `AQLX7WCs3KM_rGKijWhTCREtN-J7Mpugy5XlyMK4CiRILgAAAAAAAAAB1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC7aGzMdeI0f2PDK9lVFcJB5xUhiNyUSnfPGr5rIjUyKT8Q_Lz1YpQ_P9XKCvqVnrvfD0AYnW67BtS2ueri5CtLaAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABdAYWxpY2U6Y2hhdC5leGFtcGxlLm9yZwGIS4hX9OqhYTxhUE2zTUvq80ZReg4x3jzd1Nm0IB2dC32ER6q1D91VhqMtnKM46tVxIeWUdnTP_Q4w1rJfuAPveua_4uNN28MHp-1tdg7axVRtAzg13oPTL5fOhC3E8ww`

The second user in the examples, `@-JnF4aSvVHTkH6od32T2l-7VSW4UP60G96-H9NOv5rA`, is a genesis on server B:
`@bob:second.example.net`, with a master key and rotation key seed byte `31`.

## Appendix B: Scenarios checked by the reference models

`python3 pid_ref.py` and `python3 pid_pdu.py` run these checks and exit non-zero if any fails. Rows marked _draft_
reproduce attacks against the rules this proposal replaces. Rows marked _residual_ show an attack that succeeds by
design, followed by the check that ends it.

Known gaps are recorded in [`pid_known_gaps.json`](pid_known_gaps.json) and, where they can be exercised, in
`pid_pdu.py` itself. They are expected current limitations, not conformance failures: `Checks.gap` prints a reproduction
as `KNOWN` and does not fail the run, and it fails the run if the behaviour ever stops reproducing, so the vector is
promoted to a conformance check rather than quietly relied on. G1 and G2 are executable; G3–G7 depend on finality,
device revocation, a per-signer chain, or a self-sealing rule that this room version does not have, and are printed as
`SPEC`.

### B.1 Links, burns, Pass 0 and ingress (`pid_ref.py`)

<!-- markdownlint-disable MD013 -->

| #   | Scenario                                                                            | Outcome                                                                       |
| --- | ----------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| 1   | server genesis verifies                                                             | accepted                                                                      |
| 2   | server rotation verifies                                                            | accepted                                                                      |
| 3   | user genesis (unsigned, client commitment) verifies                                 | accepted                                                                      |
| 4   | user migration link verifies                                                        | accepted                                                                      |
| 4a  | user rotation cannot replace its committed master key                               | rejected: user master key changed                                             |
| 5   | online key cannot sign a rotation                                                   | rejected: revealed rotation key does not match commitment                     |
| 6   | tampered body fails rotation signature                                              | rejected: bad rotation signature                                              |
| 7   | T1 ex-custodian burn below an up-to-date tip is stale                               | rejected: stale: fork below the room's established tip                        |
| 8   | T1 residual: same burn in a room still at the handover tip                          | accepted                                                                      |
| 9   | T1 Pass 0: lagging-branch burn is stale once h=2 is in the merge                    | resolved `$e2`                                                                |
| 10  | T2 honest burn anchored on the common tip passes auth                               | accepted                                                                      |
| 11  | T2 _draft_ rule: attacker wins (burn ignored as 'stale', grind wins tie-break)      | draft resolved `$x`; grind took 3 tries                                       |
| 12  | T2 this MSC: burn is live, principal burned                                         | resolved `$hb`                                                                |
| 13  | T2 this MSC, before any burn: freeze at common epoch                                | resolved `$c0`                                                                |
| 14  | T2 freeze with only branch tips in conflicted set resolves to common ancestor       | resolved `$c0`                                                                |
| 15  | T2 _draft_, before any burn: attacker branch selected                               | draft resolved `$x`                                                           |
| 16  | T2 burn anchored on the frozen common epoch passes auth                             | accepted                                                                      |
| 17  | T3 _draft_ auth accepts an off-chain burn (kill with a consumed key)                | accepted                                                                      |
| 18  | T3 this MSC rejects it (branch_a must be the room tip)                              | rejected: parent is not the tip's parent                                      |
| 19  | T4 two children of the tip (unused key used twice) burn                             | accepted                                                                      |
| 20  | T4 Pass 0 selects the burn                                                          | as expected                                                                   |
| 21  | T4 sibling of the tip burns (consumed tip key; room cannot tell)                    | accepted                                                                      |
| 22  | T4 burn-only conflict with empty actives selects earliest fork height               | as expected                                                                   |
| 23  | T5 linear: highest tip wins, identical tips broken by event_id                      | as expected                                                                   |
| 24  | T5 re-posting the same height fails auth                                            | rejected: height must increment                                               |
| 25  | T6 first introduction carrying more than genesis fails auth                         | rejected: first introduction must carry exactly this principal's genesis link |
| 26  | T6 concurrent introductions that fork freeze at a genesis event                     | resolved `$ga`                                                                |
| 27  | T6 burn anchored on the frozen genesis passes auth                                  | accepted                                                                      |
| 28  | T6 Pass 0 then selects the burn                                                     | as expected                                                                   |
| 29  | T7 freeze across sweep heights 1..10 is order-independent and finds common ancestor | as expected                                                                   |
| 30  | rename arrives before the room advances its epoch tip                               | admitted                                                                      |
| 31  | pre-tip alias cannot be the origin name                                             | rejected                                                                      |
| 32  | historical deny on another validated fork branch                                    | rejected                                                                      |
| 33  | name on a branch that does not contain the room tip                                 | rejected                                                                      |
| 34  | same, with the tip branch also supplied                                             | rejected                                                                      |
| 35  | historical deny finds the oldest of multiple prior aliases                          | rejected                                                                      |
| 36  | first contact with supplied complete links evaluates ingress                        | admitted                                                                      |
| 37  | first contact without complete links defers ingress                                 | deferred                                                                      |

<!-- markdownlint-enable MD013 -->

### B.2 PDUs and event authorization (`pid_pdu.py`)

The PDU harness assumes room version 12's own auth rules (power levels, ordinary join rules) and checks only what this
proposal adds. It holds one linear room at a time; an event's `auth_events` must be the current state for their keys,
which stands in for the state-before check.

<!-- markdownlint-disable MD013 -->

| #   | Scenario                                                                       | Outcome                                                              |
| --- | ------------------------------------------------------------------------------ | -------------------------------------------------------------------- |
| 1   | P1 founding flow (create, genesis-only epochs, join, message) accepted         | room !I3DledGsc7LW_CY8ct0MGLBFY2u0StaWfGWLeOGtOr4                    |
| 2   | P1 create signed with the server's retired key is rejected                     | rejected: create not signed by creating server's current key         |
| 3   | P1 a second genesis introduction for server A is rejected (already introduced) | rejected: genesis cannot have a parent                               |
| 3a  | P1 malformed device certificate is rejected                                    | rejected: invalid base64url encoding                                 |
| 4   | P2 alice's migration link, signed by new custodian B                           | accepted                                                             |
| 4a  | P2 custodian cannot replace Alice's master key in a migration link             | rejected: user master key changed                                    |
| 5   | P2 old custodian A can no longer send as alice                                 | rejected: custodian has no active server epoch                       |
| 6   | P2 B cannot send for alice before B is introduced                              | rejected: custodian has no active server epoch                       |
| 7   | P2 server B introduced (sender alice, now custodied by B)                      | accepted                                                             |
| 8   | P2 once B is present, A's signature is refused for alice                       | rejected: not signed by the sender's custodian                       |
| 9   | P2 B cannot send for alice before she rebinds                                  | rejected: membership is bound to a different custodian               |
| 10  | P2 rebinding join via B (invite-only room, ACL open)                           | accepted                                                             |
| 11  | P2 alice sends via B                                                           | accepted                                                             |
| 12  | P3 rebinding when the ACL denies the old server, join rule invite              | rejected: rebinding refused: previous custodian denied by server ACL |
| 13  | P3 rebinding when the ACL denies the old server, join rule public              | accepted                                                             |
| 14  | P4 ex-custodian A introduces alice's h=0 prefix (no key needed)                | accepted                                                             |
| 15  | P4 ex-custodian cannot forge Alice's join without her device signature         | rejected: missing or malformed device certificate                    |
| 16  | P4 ex-custodian cannot post as Alice without her device signature              | rejected: missing or malformed device certificate                    |
| 17  | P4 a non-member cannot relay (relay requires join)                             | rejected: sender may not send this epoch event                       |
| 18  | P4 bob's server relays alice's newer link (signed by B as bob's custodian)     | accepted                                                             |
| 19  | P4 after the relay, A can no longer send as alice                              | rejected: not signed by the sender's custodian                       |
| 20  | P4 citing the pre-relay state is rejected as stale                             | rejected: auth event is not current state (state-before check)       |
| 21  | P5 retired key 0 of server A is useless where the room knows A's current tip   | rejected: not signed by a permitted signer                           |
| 22  | P5 thief with A's retired key 0 introduces a user under A's h=0 prefix         | accepted                                                             |
| 23  | P5 thief cannot join Mallory without her device signature                      | rejected: missing or malformed device certificate                    |
| 24  | P5 thief cannot post for Mallory without her device signature                  | rejected: missing or malformed device certificate                    |
| 25  | P5 bob's server relays A's newer link                                          | accepted                                                             |
| 26  | P5 after the relay, the retired key no longer verifies                         | rejected: not signed by the sender's custodian                       |
| 27  | P6 redacted server ACL keeps allow, deny                                       | as expected                                                          |
| 28  | P6 redacted rebinding member keeps membership, custodian                       | as expected                                                          |
| 29  | P6 redacted user epoch keeps all content                                       | as expected                                                          |
| 30  | P7 unknown device-certificate fields are ignored at version 1                  | accepted                                                             |
| 31  | P7 unsupported device-certificate version is rejected                          | rejected: device certificate version must be the integer 1           |
| 32  | P7 non-integer device-certificate version (`true`) is rejected                 | rejected: device certificate version must be the integer 1           |

<!-- markdownlint-enable MD013 -->

### B.3 Known gaps (`pid_known_gaps.json`)

These vectors document behaviour the proposal does not prevent. `KNOWN` means the harness reproduces it today and the
run still passes; if a row stops reproducing, the run fails and the vector should become a conformance check. `SPEC`
means the mechanism it depends on does not exist in this room version.

<!-- markdownlint-disable MD013 -->

| #   | Vector                                                                | Current outcome                                                               | Status                     |
| --- | --------------------------------------------------------------------- | ----------------------------------------------------------------------------- | -------------------------- |
| G1  | device co-signs a message on a custodian-selected pre-rotation branch | accepted; device signature does not prove the custodian chose the current tip | KNOWN, open problem 2      |
| G1  | device co-signs a state event on the same historical branch           | accepted; no checkpoint rule excludes the branch at merge                     | KNOWN, open problem 2      |
| —   | G1 control: the same retired key is refused at the room's current tip | rejected: not signed by the sender's custodian                                | PASS                       |
| G2  | two disjoint views accept lagging and advanced tips of one chain      | both accepted; neither view records the other                                 | KNOWN, open problem 1      |
| G3  | finality checkpoint signed by a retired online key                    | irreversible checkpoint inherits the historical-branch problem                | SPEC, candidate hazard     |
| G4  | finality rejects a legitimate late branch after a partition           | sealed history trades availability for no-backdating                          | SPEC, candidate tradeoff   |
| G5  | honest current custodian refuses to sign for a revoked device         | refusal is local; a former or colluding custodian still counts                | SPEC, open problem 3       |
| G6  | cloned device signs two events citing the same predecessor            | no per-signer chain, so the fork is not detectable from events alone          | SPEC, candidate mitigation |
| G7  | retired-key event outside a self-sealing rotation's causal past       | no seal rule; accepted where the room has not otherwise rejected it           | SPEC, candidate mitigation |

<!-- markdownlint-enable MD013 -->

### B.4 Cutover prototype (`pid_cutover.py`)

The prototype models the graph predicates from Open Problems 2 and 3, plus the certificate generation check. It does not
run event auth, and these rows are not room-version conformance.

<!-- markdownlint-disable MD013 -->

| #   | Check                                                                 | Outcome |
| --- | --------------------------------------------------------------------- | ------- |
| 1   | sealed rotation rejects an old-height sibling                         | PASS    |
| 2   | honest old-height ancestor survives                                   | PASS    |
| 3   | other signers are not filtered by this seal                           | PASS    |
| 4   | a relay advancement does not seal                                     | PASS    |
| 5   | a later relay does not erase the seal                                 | PASS    |
| 6   | a new seal descends from a lower seal                                 | PASS    |
| 7   | two seals at one height conflict and fall back                        | PASS    |
| 8   | the highest unambiguous seal wins                                     | PASS    |
| 9   | a seal under a lower epoch is rejected                                | PASS    |
| 10  | a same-height conflict retains the previous seal                      | PASS    |
| 11  | conflict resolution is order-independent                              | PASS    |
| 12  | duplicate seal event IDs are idempotent                               | PASS    |
| 13  | a later seal may advance from the last unambiguous seal               | PASS    |
| 14  | a later seal may descend through a conflicted lower height            | PASS    |
| 15  | a later seal may merge a lower conflict                               | PASS    |
| 16  | a higher seal's ancestry determines which old events survive          | PASS    |
| 17  | a countersigned user event survives a lower conflict                  | PASS    |
| 18  | a higher seal recovers without tainting honest events                 | PASS    |
| 19  | third-party events do not poison recovery                             | PASS    |
| 20  | siblings citing the honest tip do not erase it                        | PASS    |
| 21  | a retired seal at a lower height does not displace the current seal   | PASS    |
| 22  | seal conflict falls back only to a seal in every candidate's ancestry | PASS    |
| 23  | an initial device root is valid at genesis height zero                | PASS    |
| 24  | an initial device root may first appear at a later resolved epoch     | PASS    |
| 25  | an initial-root conflict can re-anchor later                          | PASS    |
| 26  | a root cannot name an ambiguous root as its predecessor               | PASS    |
| 27  | a same-generation root conflict freezes at the previous root          | PASS    |
| 28  | a root cannot skip a frozen generation at the same epoch height       | PASS    |
| 29  | a user-epoch advance re-anchors a frozen root                         | PASS    |
| 30  | a device root cannot claim an epoch above resolved room state         | PASS    |
| 31  | a master-key thief can freeze the re-anchored epoch too               | PASS    |
| 32  | an old-epoch insertion does not displace a higher re-anchor           | PASS    |
| 33  | root conflict falls back only to a root in every candidate's ancestry | PASS    |
| 34  | an old certificate is rejected at the new generation                  | PASS    |
| 35  | the current certificate is accepted                                   | PASS    |
| 36  | a generation bump advances by exactly one                             | PASS    |

<!-- markdownlint-enable MD013 -->

### B.5 G7 candidate merge path (`pid_pdu.py`)

This prototype submits ordinary events on separate branches, unions their PDUs, and applies the candidate seal ancestry
filter before those events can contribute. Branch events are checked by the existing ordinary auth rules when submitted.
The merge pass verifies the seal under the active server epoch and tests only the proposed G7 filter; it is not full
Matrix state resolution or room-version conformance.

<!-- markdownlint-disable MD013 -->

| Check                                                            | Outcome |
| ---------------------------------------------------------------- | ------- |
| creator links and signer links resolve the actual signing height | PASS    |
| creator and signer chains are bound to the subject server        | PASS    |
| seal signature verifies under the active epoch                   | PASS    |
| seal sender is custodied by the subject server                   | PASS    |
| a sender custodied by another server is rejected                 | PASS    |
| a non-joined seal sender is rejected                             | PASS    |
| honest old-height ancestor survives                              | PASS    |
| historical-branch message is excluded by the resolved seal       | PASS    |
| historical-branch state event is excluded before resolution      | PASS    |

<!-- markdownlint-enable MD013 -->

## Appendix C: PDU test vectors

Generated by `pid_pdu.py` from the Appendix A keys and links. Canonical JSON, content hashes, redaction and reference
hashes follow room version 12, with the redaction additions of §4.3. `origin_server_ts` values are fixed so the vectors
are reproducible. The full PDUs are in `pid_pdu_vectors.json`.

Room ID: `!I3DledGsc7LW_CY8ct0MGLBFY2u0StaWfGWLeOGtOr4`

<!-- markdownlint-disable MD013 -->

| #   | Step                                                | Type                  | Event ID                                       |
| --- | --------------------------------------------------- | --------------------- | ---------------------------------------------- |
| 1   | create                                              | `m.room.create`       | `$I3DledGsc7LW_CY8ct0MGLBFY2u0StaWfGWLeOGtOr4` |
| 2   | alice user epoch (genesis, signer_links)            | `m.room.user_epoch`   | `$n8UMx5g7QnxAfteRhJrWVj0WDBpt9Paw7pnPmLkRsKg` |
| 3   | server A epoch (genesis, signer_links)              | `m.room.server_epoch` | `$YZq1dm06PeptGXaRyb1h6tjW39QrlRR6fKO5yKr7dRg` |
| 4   | server A epoch (advance to h=1)                     | `m.room.server_epoch` | `$F87AiH7YFVJa2wwv0ml8QOz_J0kI6BYwhRGaz9lPu1o` |
| 5   | alice joins                                         | `m.room.member`       | `$czHaKqFrwb-UsxvjSnFD2n7uqN4bM4jrmKYdYyfGVEY` |
| 6   | join rules                                          | `m.room.join_rules`   | `$cBDgCF_a324GmOuuqWVo9I3ZrlZ3HdND6QEUP1q4MTg` |
| 7   | server ACL                                          | `m.room.server_acl`   | `$fzH53FiiDFVEQKgcUkZ1F3zZ2rn-8XAdjtI_rrqajCs` |
| 8   | message via A                                       | `m.room.message`      | `$5Xz17uMJaXVv9IPaZmgm9dqIOHWINznE1fS1CI9YOfQ` |
| 9   | alice moves to B (user epoch advance, signer_links) | `m.room.user_epoch`   | `$e6UqGhYFqsONNMHN2wes6dPyilHZr2C5eSNkAjwTkYs` |
| 10  | server B epoch (genesis, signer_links)              | `m.room.server_epoch` | `$UK_LxtYj5rN-B8obme5L09tOC_2KIf1cInrPpi3uKao` |
| 11  | alice rebinds to B                                  | `m.room.member`       | `$le-L3-SMGdh24j7KcgW83NglpIYj50qSU8Fta_o_qMU` |
| 12  | message via B                                       | `m.room.message`      | `$8M5Cx_QMXreLiSKB-WzLzM__526oyAlx7qbcfFCsvEI` |

<!-- markdownlint-enable MD013 -->

The full create and co-signed user-event PDUs, including their in-band device certificates and signatures, are
maintained in `pid_pdu_vectors.json`.

## Appendix D: Linear link validation

`00FC` retains linear `verify_slice` validation because chains stay short after device keys moved to
`m.room.device_root`. A leaked skip key that signs a target link body permits endpoint takeover; retained skip keys
defeat forward-secure erasure. Pass 0 and burns cannot detect a fork between skip and linear paths without expanding the
intervening links. An MMR proves inclusion of a link, not that the intervening rotations verified, so it cannot replace
`verify_slice` either.

## References

These references describe related systems and primitives that inform this proposal. They establish prior art for
individual mechanisms; they do not provide a security proof of 00FC's composition or of its room-local Pass 0, freeze,
and burn rules. Those rules are proposal-specific and are exercised by the reference models and vectors in this
repository.

The identity model draws on self-certifying identifiers and pre-rotated key-event chains [^ref-sfs] [^ref-keri]. Its
signature-validation rule is specified by ZIP-215 [^ref-zip215]. FROST is an optional threshold-signing approach for
rotation keys [^ref-frost]. The discussion of Merkle history structures is informed by Certificate Transparency
[^ref-ct]. PeerReview is related background for the candidate per-signer event chains in Open Problem 2; it does not
establish their security [^ref-peerreview]. The companion DMLS bridge's application-defined credential validation, built
on the `m.room.device_root` direction in Open Problem 3, draws on RFC 9420 [^ref-mls]. The room-identity portability
context includes MSC4291 [^ref-msc4291].

[^ref-sfs]:
    **Mazières, D., Kaminsky, M., Kaashoek, M. F., & Witchel, E. (1999).** _Separating Key Management from File System
    Security._ Proceedings of the 17th ACM Symposium on Operating Systems Principles (SOSP '99).
    [doi:10.1145/319151.319153](https://doi.org/10.1145/319151.319153).

[^ref-keri]:
    **Smith, S. M. (2019).** _Key Event Receipt Infrastructure (KERI)._ arXiv:1907.02143. Related work on
    self-certifying identifiers, pre-rotated keys, and chained key-event logs; 00FC does not adopt KERI's
    witness-receipt model. [arXiv](https://arxiv.org/abs/1907.02143).

[^ref-zip215]:
    **Zcash.** _ZIP 215: Explicitly Defining and Modifying Ed25519 Validation Rules._ Specifies signature-validation
    rules used by 00FC where signature validity affects deterministic room state.
    [ZIP 215](https://zips.z.cash/zip-0215).

[^ref-frost]:
    **Connolly, D., Komlo, C., Goldberg, I., & Wood, C. A. (2024).** _The Flexible Round-Optimized Schnorr Threshold
    (FROST) Protocol for Two-Round Schnorr Signatures._ RFC 9591. Informational RFC, Crypto Forum Research Group. FROST
    is a possible threshold-control mechanism for rotation keys; it is not required by this proposal.
    [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html).

[^ref-ct]:
    **Laurie, B., Langley, A., & Kasper, E. (2021).** _Certificate Transparency Version 2.0._ RFC 9162. Background on
    append-only Merkle logs and consistency proofs. 00FC's per-principal chains and room-state resolution have different
    semantics; an inclusion proof does not validate every chain transition.
    [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html).

[^ref-mls]:
    **Barnes, R., Beurdouche, B., Robert, R., Millican, J., Omara, E., & Cohn-Gordon, K. (2023).** _The Messaging Layer
    Security (MLS) Protocol._ RFC 9420, especially §5.3 on credentials and application-defined validation.
    [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html).

[^ref-msc4291]:
    **Matrix.org.** _MSC4291: Room IDs as hashes of the create event._ Design context for making Matrix room identifiers
    independent of server names; 00FC applies a related portability goal to principals in rooms.
    [MSC4291](https://github.com/matrix-org/matrix-spec-proposals/pull/4291).

[^ref-peerreview]:
    **Haeberlen, A., Kouznetsov, P., & Druschel, P. (2007).** _PeerReview: Practical Accountability for Distributed
    Systems._ Proceedings of the 21st ACM Symposium on Operating Systems Principles (SOSP '07), pp. 175–188.
    [doi:10.1145/1294261.1294279](https://doi.org/10.1145/1294261.1294279). Related accountability work; it does not
    analyze 00FC's proposed signer chains or room-state resolution.
