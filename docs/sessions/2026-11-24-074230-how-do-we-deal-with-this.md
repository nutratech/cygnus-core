# Reviewed summary: DMLS membership and Commit cost

This session considered a membership policy in which a current member of a
Commit's base branch can authorize membership changes, including `m.dmls.merge`.
The Matrix integration must still validate event IDs and signatures and enforce
ordinary room membership; only the power-level decision is overridden.

The benchmark measured Commit sizes of 57,473 bytes at 112 members and failed
the 60,000-byte content cap at 120 members with its specific identifiers and
payloads. This is an observed benchmark limit, not a universal member-count
limit. The DMLS crate establishes the size of a Commit; Matrix recipient
fan-out and event downloads depend on integration and federation policy.

The 60,000-byte cap applies to each event's content. It does not establish a
fixed maximum group size.
