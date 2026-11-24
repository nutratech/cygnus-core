# DMLS membership policy and compromised members

Status: **design guidance**. This document describes the policy boundary; it
does not change the DMLS wire protocol or grant new room permissions.

## The problem

MLS gives a group one cryptographic state per epoch. An application message
encrypted from that state is decryptable by the members who hold the matching
state. A sender cannot silently omit one current member while still sending in
that same group and epoch. Excluding a member requires a new MLS state that
removes them, or a distinct group that does not include them.

That is a real conflict in Matrix rooms where room authorization may prevent a
regular member from removing someone. An application-level “distrust Bob” flag
cannot make the existing group ciphertext secret from Bob.

## What this repository does today

The DMLS API accepts a `remove` operation and creates/applies MLS commits, but
the wasm API is not a Matrix room power-level or moderator authorization system.
`dmlsApplyCommit` documents sender authorization as Hydrogen's responsibility.
DMLS merge planning reconciles branch membership changes; it does not decide
whether a room member was entitled to request a removal. Therefore clients and
servers must not treat a locally generated Remove as authorized for publication
merely because MLS accepted the commit.

The MLS protocol itself does not provide Matrix roles. The room integration must
define and enforce who may publish a removal Commit. If it applies the room's
existing power-level rules unchanged, the reported scenario remains possible.

## Recommended policy

Keep ordinary room membership changes under the room's normal authorization
rules. Add a separate, explicit **security response** policy for suspected
device or account compromise. A practical policy is:

1. Any current member can submit a signed, auditable removal request that names
   the compromised member/device and gives a reason category. A request alone
   does not change the MLS group.
2. Apply a removal when the room's designated security authority approves it, or
   when a configured quorum of independent current members approves it. Define
   the authority/quorum in room policy and make the decision visible in room
   history.
3. On acceptance, publish a normal MLS Commit that removes the target, and
   require subsequent sends to use the new epoch. Do not add a hidden
   sender-side key exclusion to the existing group.
4. For urgent response when the room policy cannot be changed quickly, stop
   sending sensitive content in that room and use a separately provisioned
   secure room/group with an explicit member list. Treat it as a distinct
   conversation; this repository does not currently define transparent same-room
   subgroup semantics.

The exact quorum, emergency authority, and appeal/rejoin behavior are product
and room-policy decisions. The crypto layer should consume an authorized
decision, not invent these rules.

## Consequences

- A removal request and its approval should be auditable, including the target
  device identity and the resulting Commit.
- A removed member cannot decrypt messages from the resulting epoch, but this
  does not retract content or keys they already obtained.
- A quorum policy trades speed against protection from malicious removals;
  emergency policy should be explicit rather than an undocumented exception.
- A separate group avoids sharing future keys with the excluded member, but
  clients must present it as a separate conversation unless a future protocol
  specifies how multiple MLS groups map to one Matrix room.

## Implementation boundary

Keep MLS validation and merge behavior in DMLS. Enforce room policy before a
removal Commit is accepted into room state or published. The current wasm API
does not need a new cryptographic “exclude member” operation; a future client or
server integration can add request/approval events and policy checks around the
existing Remove Commit path.
