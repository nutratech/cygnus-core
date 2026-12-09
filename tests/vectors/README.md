# Vendored MSC00FC test vectors

These files are copied verbatim from the proposal repository so the
conformance tests do not depend on a sibling checkout or on the network.
The table below lists the three PID vector files. The broader
`provenance.json` manifest additionally hashes the DMLS fixtures
(`tests/vectors/dmls/`) and the reference models (`tools/reference_models/`).
The DMLS fixture files and the unmodified reference models are copied from the
same `proposals/` directory at the same commit. `dmls_tree.py` has a local
subtree-validation and parent-hash adjustment so malformed-tree checks match
the Rust model, and `test_dmls.py` carries the matching conformance cases;
their manifest hashes record the checked-in versions. Only
`tools/reference_models/check.py` and `requirements.txt` are otherwise
maintained here.

| File                   | Source path                      | SHA-256                                                            |
| ---------------------- | -------------------------------- | ------------------------------------------------------------------ |
| `pid_vectors.json`     | `proposals/pid_vectors.json`     | `43c7f35e5fd8fc9a3e6162407cf2eaf2bccf2c031ea453042aaaff3f5978d0bc` |
| `pid_pdu_vectors.json` | `proposals/pid_pdu_vectors.json` | `fd05482bee5f973793cd3aa4e99762b14b60f26ad0da1c1a24b49b706d912c93` |
| `pid_known_gaps.json`  | `proposals/pid_known_gaps.json`  | `61159a3aac4536fc85d62c86a5acbda0d438c05920b5d60ee2a678d42c9cc9cb` |

- Source: `https://gitlab.com/wombat-foundation/proposals` (or the
  `../proposals` checkout), commit `93b7389a2348d7e25b5c48165a779443aefc6e26`.
- License: Apache License 2.0. See `LICENSE-APACHE`, copied from the source
  repository's `LICENSE`.
- Regenerating: the vectors are produced by `proposals/pid_ref.py` and
  `proposals/pid_pdu.py`. Those scripts are the reference model; do not edit
  the JSON by hand.

`pid_known_gaps.json` is the expected-failure list (G1–G7). It is vendored so
the harness can assert that known gaps stay gaps instead of silently passing.

When updating the source commit, refresh all three PID vector files, the
`provenance.json` manifest, the DMLS fixtures, and the reference-model files in
the same change. Update the PID vector SHA-256 table above alongside the vector
files and provenance manifest. Re-apply the local `dmls_tree.py` validation
changes and the matching `test_dmls.py` cases after copying the upstream files,
then update their manifest hashes; a plain copy would drop those adjustments.
