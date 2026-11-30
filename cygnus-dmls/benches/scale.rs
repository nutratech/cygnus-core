//! Wall-clock and size probe for DMLS membership operations.
//!
//! This is a measurement harness, not a correctness test. Run it explicitly:
//!
//! ```text
//! DMLS_SCALE_N=96 DMLS_SCALE_K=8 DMLS_SCALE_M=4 \
//!   cargo bench -p cygnus-dmls --bench scale
//! ```
//!
//! `N` is the group size, `K` the number of members removed, and `M` the number
//! of members issuing a concurrent removal on the same base. Setup adds members
//! in chunks small enough to keep each Commit under `MAX_CONTENT_BYTES`; its
//! cost is reported separately.
//!
//! **`N` is limited by the wire format, not by this harness.** A Commit carries
//! the `group_info` ratchet tree, and `content.rs` caps one content at 60,000
//! canonical-JSON bytes. In this benchmark, `N=112` builds and `N=120` fails
//! with `content exceeds 60000 bytes`; these observations depend on the
//! benchmark identifiers and payloads. Sizes like 1k or
//! 100k cannot be constructed at all, so there is nothing to measure there until
//! the transport stops carrying the full tree in each Commit.
//!
//! The numbers are observations on one machine. They are not a worst-case
//! proof: the cost of a Commit follows the copath resolutions it updates, and a
//! heavily blanked tree can be much worse than a balanced one.

use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use cygnus_core::DeviceCertificate;
use cygnus_dmls::content::{CommitContent, ExtremityRef};
use cygnus_dmls::device_root::{DeviceRoot, DeviceRootRegistry};
use cygnus_dmls::engine::{self, CommitOp, Signer};
use cygnus_dmls::merge::ExtremityId;
use cygnus_dmls::registry::GroupEntry;
use cygnus_dmls::wire::MemberKey;
use cygnus_dmls::MemberIdentity;
use ed25519_zebra::SigningKey;

const GROUP_ID: [u8; 32] = [0x5a; 32];

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A deterministic user principal (`@` plus 43 base64url characters).
fn principal_for(index: usize) -> String {
    let mut raw = [0u8; 32];
    raw[..8].copy_from_slice(&(index as u64).to_be_bytes());
    raw[8] = 0x11;
    format!("@{}", B64.encode(raw))
}

fn seed_for(index: usize) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(index as u64).to_be_bytes());
    seed[8] = 0x22;
    seed
}

fn signer_for(index: usize) -> Signer {
    let identity = MemberIdentity::new(principal_for(index), format!("D{index}")).unwrap();
    Signer::new(identity, seed_for(index))
}

fn member_for(index: usize) -> MemberKey {
    MemberKey {
        principal: principal_for(index),
        device_id: format!("D{index}"),
    }
}

fn millis(elapsed: Duration) -> String {
    format!("{:.1} ms", elapsed.as_secs_f64() * 1e3)
}

#[allow(clippy::cast_precision_loss)]
fn mb(bytes: usize) -> String {
    format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// One member's serialized `KeyPackage` and the secrets blob that redeems it.
struct Package {
    encoded: Vec<u8>,
    secrets: Vec<u8>,
}

fn key_packages(n: usize, cache: &mut Vec<Package>) {
    if cache.len() == n - 1 {
        return;
    }
    cache.clear();
    for index in 1..n {
        let out = engine::key_package(&signer_for(index), None).unwrap();
        let text = out
            .content
            .get("key_package")
            .and_then(|value| value.as_str())
            .expect("key_package content");
        cache.push(Package {
            encoded: B64.decode(text).expect("base64 key package"),
            secrets: out.secrets,
        });
    }
}

struct Setup {
    alice: Signer,
    entry: GroupEntry,
    commit_id: [u8; 32],
    epoch: u64,
    welcome: Vec<u8>,
    /// Secrets for members `1..=m`, for joiners that need their own entry.
    secrets: Vec<Vec<u8>>,
}

/// The largest batch that keeps a Commit's JSON under the content cap.
const ADD_CHUNK: usize = 32;

/// Create a group of `n` members by adding members in chunks, so each Commit
/// stays under the content-size cap. The `m` members that need their own entry
/// join in the final chunk, whose Welcome is returned.
fn setup(n: usize, m: usize, packages: &mut Vec<Package>) -> Setup {
    let alice = signer_for(0);
    let created = Instant::now();
    let (branch, summary) = engine::create_group(&alice, GROUP_ID).unwrap();
    let create = created.elapsed();

    let mut entry = GroupEntry::new(GROUP_ID);
    entry.insert_root(summary.commit_id, branch).unwrap();

    let key_gen_started = Instant::now();
    key_packages(n, packages);
    let key_packages_elapsed = key_gen_started.elapsed();
    let secrets: Vec<Vec<u8>> = packages.iter().take(m).map(|p| p.secrets.clone()).collect();

    // Add everyone except the joiners first, then the joiners last so the final
    // Welcome gives them the tip state.
    let non_joiners: Vec<usize> = (m + 1..n).collect();
    let mut chunks: Vec<Vec<usize>> = non_joiners
        .chunks(ADD_CHUNK)
        .map(<[usize]>::to_vec)
        .collect();
    if m > 0 {
        chunks.push((1..=m).collect());
    }

    let added = Instant::now();
    let mut commit_id = summary.commit_id;
    let mut epoch = 0;
    let mut welcome = Vec::new();
    let mut commit_bytes = 0;
    for (index, chunk) in chunks.iter().enumerate() {
        let encoded: Vec<Vec<u8>> = chunk
            .iter()
            .map(|member| packages[member - 1].encoded.clone())
            .collect();
        let out = engine::commit(
            &mut entry,
            &alice,
            &tip_ref(epoch, commit_id),
            &CommitOp::AddAll(encoded),
        )
        .unwrap();
        commit_id = out.commit_id;
        epoch = out.summary.mls_epoch;
        commit_bytes = out.content.to_string().len();
        if index + 1 == chunks.len() {
            welcome = out.welcome.expect("the final Add produces a Welcome");
        }
    }
    let add = added.elapsed();

    println!(
        "  setup: create {} | key packages {} | {} AddAll Commits, {} members {} | last commit JSON {} bytes",
        millis(create),
        millis(key_packages_elapsed),
        chunks.len(),
        n - 1,
        millis(add),
        commit_bytes,
    );
    assert_eq!(
        entry.branch(&commit_id).unwrap().group().members().count(),
        n
    );
    Setup {
        alice,
        entry,
        commit_id,
        epoch,
        welcome,
        secrets,
    }
}

fn tip_ref(epoch: u64, commit_id: [u8; 32]) -> ExtremityRef {
    ExtremityRef::new(ExtremityId::new(epoch, commit_id), "$tip")
}

/// A registry that certifies every member, as the merge planner requires.
fn registry(n: usize, cache: &mut Option<DeviceRootRegistry>) -> &DeviceRootRegistry {
    if cache.is_none() {
        let started = Instant::now();
        let masters = (0..n).map(|index| {
            let master = SigningKey::from(seed_for(index).map(|byte| byte.wrapping_add(0x40)));
            (
                principal_for(index),
                <[u8; 32]>::from(master.verification_key()),
            )
        });
        let mut registry = DeviceRootRegistry::new(masters);
        for index in 0..n {
            let master = SigningKey::from(seed_for(index).map(|byte| byte.wrapping_add(0x40)));
            let self_signing =
                SigningKey::from(seed_for(index).map(|byte| byte.wrapping_add(0x80)));
            registry
                .install_root(DeviceRoot {
                    principal: principal_for(index),
                    user_epoch_height: 1,
                    generation: 1,
                    self_signing_key: <[u8; 32]>::from(self_signing.verification_key()),
                })
                .unwrap();
            let certificate = DeviceCertificate::issue(
                &principal_for(index),
                &master,
                &self_signing,
                &format!("D{index}"),
                &SigningKey::from(seed_for(index)),
            )
            .unwrap();
            registry
                .certify(&principal_for(index), &certificate)
                .unwrap();
        }
        println!("  registry: {n} certified devices");
        println!("  registry build: {}", millis(started.elapsed()));
        *cache = Some(registry);
    }
    cache.as_ref().unwrap()
}

fn phase_batched_remove(n: usize, k: usize, m: usize, packages: &mut Vec<Package>) {
    let Setup {
        alice,
        mut entry,
        commit_id,
        epoch,
        ..
    } = setup(n, m, packages);
    println!("  exported state: {}", mb(entry.export().unwrap().len()));
    let fork_started = Instant::now();
    let forked = entry.branch(&commit_id).unwrap().fork().unwrap();
    println!(
        "  fork one held branch: {} (reloaded epoch {})",
        millis(fork_started.elapsed()),
        forked.epoch()
    );
    drop(forked);

    let targets: Vec<MemberKey> = (n - k..n).map(member_for).collect();
    let batched = Instant::now();
    let out = engine::commit(
        &mut entry,
        &alice,
        &tip_ref(epoch, commit_id),
        &CommitOp::Merge {
            removes: targets,
            adds: Vec::new(),
        },
    )
    .unwrap();
    println!(
        "  Remove {k} in one Commit: {} | commit JSON {} | members {}",
        millis(batched.elapsed()),
        mb(out.content.to_string().len()),
        out.summary.members.len(),
    );
}

fn phase_sequential_remove(n: usize, k: usize, m: usize, packages: &mut Vec<Package>) {
    let Setup {
        alice,
        mut entry,
        mut commit_id,
        mut epoch,
        ..
    } = setup(n, m, packages);
    let sequential = Instant::now();
    for target in (n - k..n).map(member_for) {
        let out = engine::commit(
            &mut entry,
            &alice,
            &tip_ref(epoch, commit_id),
            &CommitOp::Remove(target),
        )
        .unwrap();
        commit_id = out.commit_id;
        epoch = out.summary.mls_epoch;
    }
    let sequential = sequential.elapsed();
    println!(
        "  {k} separate Remove Commits: {} total | {} each | members {}",
        millis(sequential),
        millis(sequential / u32::try_from(k).unwrap_or(1)),
        entry.branch(&commit_id).unwrap().group().members().count(),
    );
}

fn phase_concurrent_merge(n: usize, m: usize, packages: &mut Vec<Package>) {
    let Setup {
        mut entry,
        commit_id: base_commit,
        epoch: base_epoch,
        welcome,
        secrets,
        ..
    } = setup(n, m, packages);
    let mut tips = Vec::with_capacity(m);
    let mut join_roots = None;
    let join_registry = registry(n, &mut join_roots);
    let concurrent = Instant::now();
    for joiner in 1..=m {
        let (branch, _) = engine::join_welcome(
            &signer_for(joiner),
            &secrets[joiner - 1],
            &welcome,
            &GROUP_ID,
            base_commit,
            join_registry,
        )
        .unwrap();
        let mut peer = GroupEntry::new(GROUP_ID);
        peer.insert_root(base_commit, branch).unwrap();
        let target = member_for(n - m + joiner - 1);
        let out = engine::commit(
            &mut peer,
            &signer_for(joiner),
            &tip_ref(base_epoch, base_commit),
            &CommitOp::Remove(target),
        )
        .unwrap();
        let ctx = engine::ApplyCtx {
            sender: signer_for(joiner).member_key(),
            ancestors: ["$tip".to_owned()].into_iter().collect(),
        };
        let applied = engine::apply_commit(
            &mut entry,
            cygnus_dmls::wire::COMMIT_EVENT,
            &out.content,
            &ctx,
        )
        .unwrap();
        assert!(matches!(applied, engine::ApplyOutcome::Applied(_)));
        tips.push(out.commit_id);
    }
    println!(
        "  {m} concurrent Remove Commits from distinct members: {}",
        millis(concurrent.elapsed())
    );

    let mut registry_cache = None;
    let registry = registry(n, &mut registry_cache);
    let planned = Instant::now();
    let outcome = engine::plan_merge(&entry, &tips, registry).unwrap();
    let planned = planned.elapsed();
    match outcome {
        engine::PlanOutcome::Planned(plan) => println!(
            "  plan_merge over {m} tips: {} | removes {} | members {}",
            millis(planned),
            plan.removes.len(),
            plan.members.len(),
        ),
        other => panic!("expected a plan, got {other:?}"),
    }
}

fn phase_blanked_tree(n: usize, packages: &mut Vec<Package>) {
    let Setup {
        alice,
        mut entry,
        mut commit_id,
        mut epoch,
        ..
    } = setup(n, 0, packages);

    // Keep leaf 0 and odd-indexed leaves, removing the even-indexed leaves
    // above 0. This leaves a sparse, heavily blanked tree for the next path.
    let blank_targets: Vec<MemberKey> = (2..n).step_by(2).map(member_for).collect();
    let blanking = Instant::now();
    let out = engine::commit(
        &mut entry,
        &alice,
        &tip_ref(epoch, commit_id),
        &CommitOp::Merge {
            removes: blank_targets,
            adds: Vec::new(),
        },
    )
    .unwrap();
    let blanking_elapsed = blanking.elapsed();
    commit_id = out.commit_id;
    epoch = out.summary.mls_epoch;
    println!(
        "  blank tree setup: {} | survivors {} of {n}",
        millis(blanking_elapsed),
        out.summary.members.len(),
    );

    // Removing leaf 1 exercises an UpdatePath on the sparse tree. Report both
    // the event JSON and the binary MLS Commit that contains its UpdatePath.
    let measured = Instant::now();
    let out = engine::commit(
        &mut entry,
        &alice,
        &tip_ref(epoch, commit_id),
        &CommitOp::Remove(member_for(1)),
    )
    .unwrap();
    let elapsed = measured.elapsed();
    let content =
        CommitContent::parse(cygnus_dmls::wire::COMMIT_EVENT, &out.content, &GROUP_ID).unwrap();
    println!(
        "  Remove on blanked tree: {} | event JSON {} bytes | MLS Commit/UpdatePath {} bytes | group_info {} bytes",
        millis(elapsed),
        out.content.to_string().len(),
        content.commit.len(),
        content.group_info.len(),
    );
}

fn main() {
    #[cfg(feature = "logging")]
    cygnus_log::init();

    let n = env_usize("DMLS_SCALE_N", 96);
    assert!(n >= 4, "n must leave distinct senders and targets");
    let k = env_usize("DMLS_SCALE_K", 8).min(n - 1).max(1);
    let m = env_usize("DMLS_SCALE_M", 4).clamp(
        1,
        ((n - 1) / 2).min(cygnus_dmls::registry::MAX_HELD_EXTREMITIES),
    );

    let mut packages = Vec::new();
    println!("\n=== DMLS scale: n={n}, k={k}, m={m} ===");
    phase_batched_remove(n, k, m, &mut packages);
    phase_sequential_remove(n, k, m, &mut packages);
    phase_concurrent_merge(n, m, &mut packages);
    phase_blanked_tree(n, &mut packages);
}
