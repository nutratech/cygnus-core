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

The DMLS API accepts a `remove` operation (`api.rs`, decoded to
`CommitOp::Remove`) and the engine builds the commit with
`group.remove_members(...)` (`engine.rs`). Its only checks are that the signer
holds its own leaf (`verify_own_leaf`), the target is in the group, and the
target is not the signer (`leaves_of` rejects `self_remove`). **There is no
admin, power-level, or moderator check in `cygnus-dmls`.** Any member can commit
a Remove of any other member, and peers apply it. The test
`non_creator_member_can_commit_a_remove` pins this so a policy check cannot be
added to the engine silently.

DMLS merge planning reconciles branch membership changes; it does not decide
whether a member was entitled to request a removal. `dmlsApplyCommit` documents
sender authorization as Hydrogen's responsibility. Therefore the question of who
may remove whom is decided entirely by the Matrix integration, not by MLS or
cygnus.

If the integration applies the room's existing power-level rules unchanged to
`m.dmls.commit` events, the reported scenario (a non-admin who knows a member is
compromised cannot remove them) remains possible. If it authorizes a commit as
"sent by a member of the branch being extended", the scenario is solved.

## Recommended policy

Authorize every membership-changing Commit event, including both
`m.dmls.commit` and `m.dmls.merge`, when its sender is a current member of its
base branch, regardless of Matrix power level. Preserve Matrix event-ID and
signature validation and ordinary room-membership checks; override only the
power-level decision. Any eligible member may therefore commit a Remove of
another member. This gives the group immediate cryptographic control over its
membership and avoids letting room moderators veto a security response. Room
policy may still govern ordinary Matrix membership events; those events do not
grant a member a veto over MLS key rotation.

For urgent response when a client cannot use this rule, stop sending sensitive
content in the affected group and use a separately provisioned secure room/group
with an explicit member list. Treat it as a distinct conversation; this
repository does not define transparent same-room subgroup semantics. Approval by
an authority or quorum is a possible alternative integration policy, but it
reinstates the veto this design is intended to avoid.

## Consequences

- A removal Commit should be auditable, including the target device identity and
  its sender.
- A removed member cannot decrypt messages from the resulting epoch, but this
  does not retract content or keys they already obtained.
- Allowing any member to remove another also allows malicious or mistaken
  removals. The resulting Commit is visible, and the removed member may need to
  rejoin under the room's normal membership and key-package rules.
- A separate group avoids sharing future keys with the excluded member, but
  clients must present it as a separate conversation unless a future protocol
  specifies how multiple MLS groups map to one Matrix room.

## Implementation boundary

Keep MLS validation and merge behavior in DMLS. In the Matrix integration,
authorize DMLS Commit and Merge events based on sender membership in the named
base branch, independently of Matrix power levels, while retaining the checks
above. The current wasm API needs no new
cryptographic “exclude member” operation; a future Hydrogen integration must
implement and test this event authorization rule.
