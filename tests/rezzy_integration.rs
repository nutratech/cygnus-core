//! Rezzy base-authorization adapter tests. Compiled only with `state-res`.

#![cfg(feature = "state-res")]

use cygnus_core::seal::{GraphEvent, SealGraph};
use cygnus_core::{
    auth::{AuthContext, MemberState},
    binding::validate_server_acl_content,
    rezzy_integration::{
        adapter_event, authorize_pdu, base_auth_applies, check_base_auth,
        validate_auth_event_citations, Authorized, EventMap, RezzyError, RoomAuthState,
    },
};
use rezzy::{json, JsonValue as Value};
use std::collections::BTreeMap;

const CREATOR: &str = "@creator";

fn with_event_id(mut event: Value) -> Value {
    let id = cygnus_core::envelope::event_id(&event).unwrap();
    event
        .as_object_mut()
        .unwrap()
        .insert("event_id".to_owned(), Value::from(id));
    event
}

fn create_event() -> Value {
    with_event_id(json!({
        "type": "m.room.create",
        "state_key": "",
        "sender": CREATOR,
        "room_id": "!room",
        "depth": 0,
        "origin_server_ts": 1,
        "prev_events": [],
        "auth_events": [],
        "content": {
            "room_version": "tk.nutra.cygnus.12",
            "creator_links": {"server": [], "user": []}
        }
    }))
}

fn create_id() -> String {
    create_event()["event_id"].as_str().unwrap().to_owned()
}

fn member_event() -> Value {
    let create_id = create_id();
    with_event_id(json!({
        "type": "m.room.member",
        "state_key": CREATOR,
        "sender": CREATOR,
        "room_id": "!room",
        "depth": 1,
        "origin_server_ts": 2,
        "prev_events": [create_id.clone()],
        "auth_events": [create_id],
        "content": {"membership": "join", "custodian": "~server"}
    }))
}

fn member_id() -> String {
    member_event()["event_id"].as_str().unwrap().to_owned()
}

fn message_event(sender: &str, depth: u64) -> Value {
    let member_id = member_id();
    json!({
        "event_id": format!("$message{depth}"),
        "type": "m.room.message",
        "sender": sender,
        "room_id": "!room",
        "depth": depth,
        "origin_server_ts": 3,
        "prev_events": [member_id.clone()],
        "auth_events": [member_id],
        "content": {"msgtype": "m.text", "body": "hi"}
    })
}

fn room_state() -> RoomAuthState {
    let create_id = create_id();
    let member_id = member_id();
    RoomAuthState::from_state_events([(create_id, create_event()), (member_id, member_event())])
        .unwrap()
}

#[test]
fn cutover_filter_excludes_historical_state_candidates_before_selection() {
    let historical = with_event_id(json!({
        "type": "m.room.topic",
        "state_key": "",
        "sender": "@server",
        "room_id": "!room",
        "depth": 2,
        "origin_server_ts": 3,
        "prev_events": ["$before-seal"],
        "auth_events": [],
        "content": {"topic": "historical"}
    }));
    let current = with_event_id(json!({
        "type": "m.room.topic",
        "state_key": "",
        "sender": "@server",
        "room_id": "!room",
        "depth": 4,
        "origin_server_ts": 5,
        "prev_events": ["$seal"],
        "auth_events": [],
        "content": {"topic": "current"}
    }));
    let historical_id = historical["event_id"].as_str().unwrap().to_owned();
    let current_id = current["event_id"].as_str().unwrap().to_owned();

    let mut graph = SealGraph::new();
    for event in [
        GraphEvent::plain("$before-seal", &[], "@server", 0),
        GraphEvent::sealed("$seal", &[], "@server", 1, 1),
        GraphEvent::plain(&historical_id, &["$before-seal"], "@server", 0),
        GraphEvent::plain(&current_id, &["$seal"], "@server", 1),
    ] {
        graph.insert(event).unwrap();
    }

    let candidates = [
        (historical_id.clone(), historical),
        (current_id.clone(), current),
    ];
    let eligible =
        RoomAuthState::filter_state_events_after_seal(candidates.clone(), &graph, None).unwrap();
    assert_eq!(eligible.len(), 2);

    let state =
        RoomAuthState::from_state_events_after_seal(candidates, &graph, Some("$seal")).unwrap();
    let topic = state.get("m.room.topic", "").unwrap();
    assert_eq!(topic.event_id, current_id);
}

#[test]
fn cutover_filter_requires_candidates_and_seal_in_the_graph() {
    let candidate = with_event_id(json!({
        "type": "m.room.topic",
        "state_key": "",
        "sender": "@server",
        "room_id": "!room",
        "depth": 1,
        "origin_server_ts": 1,
        "prev_events": [],
        "auth_events": [],
        "content": {"topic": "candidate"}
    }));
    let id = candidate["event_id"].as_str().unwrap().to_owned();

    let graph = SealGraph::new();
    assert!(matches!(
        RoomAuthState::from_state_events_after_seal(
            [(id.clone(), candidate.clone())],
            &graph,
            None
        ),
        Err(RezzyError::Parse(_))
    ));

    let mut graph = SealGraph::new();
    graph
        .insert(GraphEvent::plain(&id, &[], "@server", 0))
        .unwrap();
    let forged = with_event_id(json!({
        "type": "m.room.topic",
        "state_key": "",
        "sender": "@server",
        "room_id": "!room",
        "depth": 2,
        "origin_server_ts": 1,
        "prev_events": [],
        "auth_events": [],
        "content": {"topic": "forged"}
    }));
    assert!(matches!(
        RoomAuthState::filter_state_events_after_seal([(id.clone(), forged)], &graph, None),
        Err(RezzyError::EventId { .. })
    ));
    assert!(matches!(
        RoomAuthState::from_state_events_after_seal(
            [(id.clone(), candidate.clone())],
            &graph,
            Some(&id)
        ),
        Err(RezzyError::Parse(_))
    ));
    assert!(matches!(
        RoomAuthState::from_state_events_after_seal([(id, candidate)], &graph, Some("$seal")),
        Err(RezzyError::Parse(_))
    ));
}

fn event_map() -> EventMap {
    [create_event(), member_event()]
        .into_iter()
        .map(|event| {
            let id = event["event_id"].as_str().unwrap().to_owned();
            let mut adapted = adapter_event(&event).unwrap();
            adapted.event_id.clone_from(&id);
            (id, adapted)
        })
        .collect()
}

#[test]
fn cygnus_room_version_is_native_to_rezzy_and_the_event_is_untouched() {
    use rezzy::basespec::rezzy_types::StateResVersion;
    assert_eq!(
        StateResVersion::from_room_version("tk.nutra.cygnus.12"),
        Some(StateResVersion::V2_1)
    );
    let create = create_event();
    let lean = adapter_event(&create).unwrap();
    assert_eq!(
        lean.content.get("room_version").and_then(Value::as_str),
        Some("tk.nutra.cygnus.12")
    );
}

#[test]
fn joined_creator_message_passes_base_authorization_with_citations() {
    let state = room_state();
    let events = event_map();
    assert_eq!(
        check_base_auth(&message_event(CREATOR, 2), &state, Some(&events)),
        Ok(())
    );
}

#[test]
fn non_member_message_fails_base_authorization() {
    let state = room_state();
    let error = check_base_auth(&message_event("@stranger", 2), &state, None).unwrap_err();
    assert!(matches!(error, RezzyError::Auth(_)), "{error}");
}

#[test]
fn missing_auth_event_citation_is_rejected() {
    let state = room_state();
    let mut events = event_map();
    events.remove(&member_id());
    let error = check_base_auth(&message_event(CREATOR, 2), &state, Some(&events)).unwrap_err();
    assert!(matches!(error, RezzyError::Auth(_)), "{error}");
}

/// The adapter's explicit citation check rejects a cited event that is no
/// longer current state, including citations base auth may not require.
#[test]
fn superseded_citation_is_rejected_by_citation_validation() {
    let state = room_state();
    let mut events = event_map();
    let mut old = adapter_event(&member_event()).unwrap();
    old.event_id = "$old-member".to_owned();
    events.insert(old.event_id.clone(), old);
    let mut message = message_event(CREATOR, 2);
    message["auth_events"] = json!(["$old-member"]);
    let error = validate_auth_event_citations(&message, &state, &events).unwrap_err();
    assert!(matches!(error, RezzyError::Auth(_)), "{error}");
}

/// A required auth-event citation naming a superseded member event is also
/// caught by Rezzy's own `auth_events` selection check, independent of the
/// adapter's explicit citation validation.
#[test]
fn superseded_citation_is_rejected_by_base_auth() {
    let state = room_state();
    let mut events = event_map();
    let mut old = adapter_event(&member_event()).unwrap();
    old.event_id = "$old-member".to_owned();
    events.insert(old.event_id.clone(), old);
    let mut message = message_event(CREATOR, 2);
    message["auth_events"] = json!(["$old-member"]);
    let error = check_base_auth(&message, &state, Some(&events)).unwrap_err();
    assert!(matches!(error, RezzyError::Auth(_)), "{error}");
}

#[test]
fn create_in_auth_events_is_rejected_for_v12() {
    let mut message = message_event(CREATOR, 2);
    message["auth_events"] = json!([create_id(), member_id()]);
    let error = check_base_auth(&message, &room_state(), Some(&event_map())).unwrap_err();
    assert!(
        error.to_string().contains("m.room.create in auth_events"),
        "{error}"
    );
}

#[test]
fn duplicate_state_pairs_are_rejected() {
    let mut second = member_event();
    second["event_id"] = json!("$other-member");
    let create = create_event();
    let member = member_event();
    let error = RoomAuthState::from_state_events([
        (create_id(), create),
        (member_id(), member),
        ("$other-member".to_owned(), second),
    ])
    .unwrap_err();
    assert!(matches!(error, RezzyError::EventId { .. }), "{error}");
}

#[test]
fn state_event_pair_must_match_its_embedded_event_id() {
    let mut member = member_event();
    member["event_id"] = json!("$embedded");
    let error = RoomAuthState::from_state_events([("$supplied".to_owned(), member)]).unwrap_err();
    assert!(matches!(error, RezzyError::EventId { .. }), "{error}");
}

#[test]
fn conflicting_pdus_with_the_same_state_event_id_are_rejected() {
    let first = member_event();
    let mut second = first.clone();
    second["content"]["custodian"] = json!("~other");
    let error = RoomAuthState::from_state_events([(member_id(), first), (member_id(), second)])
        .unwrap_err();
    assert!(matches!(error, RezzyError::EventId { .. }), "{error}");
}

#[test]
fn stale_epoch_auth_event_citation_is_rejected() {
    let state = room_state();
    let mut events = event_map();
    let mut stale_member = adapter_event(&member_event()).unwrap();
    stale_member.event_id = "$stale-member".to_owned();
    events.insert(stale_member.event_id.clone(), stale_member);
    let epoch = json!({
        "type": "m.room.user_epoch",
        "event_id": "$epoch",
        "auth_events": ["$stale-member"]
    });
    let error = validate_auth_event_citations(&epoch, &state, &events).unwrap_err();
    assert!(matches!(error, RezzyError::Auth(_)), "{error}");
}

/// Applies the fixture events in order and checks base authorization on each.
#[test]
fn p1_fixture_events_pass_rezzy_base_authorization() {
    let fixture = Value::parse(include_str!("vectors/pid_pdu_vectors.json")).unwrap();
    let events = fixture.get("events").and_then(Value::as_array).unwrap();
    let mut state_events: std::collections::BTreeMap<(String, String), (String, Value)> =
        std::collections::BTreeMap::new();
    let mut known = EventMap::new();
    let mut checked = 0;

    for (index, entry) in events.iter().enumerate() {
        let event_id = entry
            .get("event_id")
            .and_then(Value::as_str)
            .unwrap()
            .to_owned();
        let mut pdu = entry.get("pdu").unwrap().clone();
        pdu.as_object_mut()
            .unwrap()
            .insert("event_id".to_owned(), Value::String(event_id.clone()));

        let state = RoomAuthState::from_state_events(state_events.values().cloned()).unwrap();
        if base_auth_applies(&pdu) {
            check_base_auth(&pdu, &state, Some(&known))
                .unwrap_or_else(|error| panic!("event {index} ({event_id}): {error}"));
            checked += 1;
        }

        known.insert(event_id.clone(), adapter_event(&pdu).unwrap());
        if let Some(state_key) = pdu.get("state_key").and_then(Value::as_str) {
            let event_type = pdu.get("type").and_then(Value::as_str).unwrap().to_owned();
            state_events.insert((event_type, state_key.to_owned()), (event_id, pdu));
        }
    }

    assert_eq!(known.len(), events.len());
    // Epoch and seal events are skipped by design; the rest must be checked.
    assert_eq!(checked, 7, "unexpected number of P1 events base-authorized");
}

/// The vendored P1–P3 PDUs, each with its `event_id` attached.
fn fixture_pdus() -> Vec<(String, Value)> {
    let fixture = Value::parse(include_str!("vectors/pid_pdu_vectors.json")).unwrap();
    fixture
        .get("events")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|entry| {
            let event_id = entry.get("event_id").and_then(Value::as_str).unwrap();
            let mut pdu = entry.get("pdu").unwrap().clone();
            pdu["event_id"] = Value::String(event_id.to_owned());
            (event_id.to_owned(), pdu)
        })
        .collect()
}

/// Room state and the matching Cygnus view, advanced one accepted PDU at a
/// time, as a server applying a linear history would.
#[derive(Default)]
struct Replay {
    state_events: BTreeMap<(String, String), (String, Value)>,
    known: EventMap,
    context: AuthContext,
}

impl Replay {
    fn authorize(&self, event_id: &str, pdu: &Value) -> Result<Authorized, RezzyError> {
        let state = RoomAuthState::from_state_events(self.state_events.values().cloned()).unwrap();
        authorize_pdu(pdu, event_id, &self.context, &state, &self.known)
    }

    /// Record an accepted event in the replay's event store and selected state.
    fn apply(&mut self, event_id: &str, pdu: &Value, authorized: Authorized) {
        match authorized {
            Authorized::Create(create) => {
                self.context.creators.insert(create.user_principal.to_id());
            }
            Authorized::Epoch(epoch) => {
                self.context.insert_epoch(*epoch);
            }
            Authorized::Seal(_) => {}
            Authorized::Event => {
                let content = &pdu["content"];
                match pdu["type"].as_str() {
                    Some("m.room.member") => {
                        self.context.members.insert(
                            pdu["state_key"].as_str().unwrap().to_owned(),
                            MemberState {
                                membership: content["membership"].as_str().unwrap().to_owned(),
                                custodian: content["custodian"].as_str().map(str::to_owned),
                            },
                        );
                    }
                    Some("m.room.join_rules") => {
                        self.context.join_rule = content["join_rule"].as_str().map(str::to_owned);
                    }
                    Some("m.room.server_acl") => {
                        self.context.server_acl =
                            Some(validate_server_acl_content(content).unwrap());
                    }
                    _ => {}
                }
            }
        }
        self.known
            .insert(event_id.to_owned(), adapter_event(pdu).unwrap());
        if let Some(state_key) = pdu.get("state_key").and_then(Value::as_str) {
            let event_type = pdu["type"].as_str().unwrap().to_owned();
            self.state_events.insert(
                (event_type, state_key.to_owned()),
                (event_id.to_owned(), pdu.clone()),
            );
        }
    }

    /// Authorize and apply every PDU in order, as a linear server history would.
    fn run(pdus: &[(String, Value)]) -> Self {
        let mut replay = Self::default();
        for (index, (event_id, pdu)) in pdus.iter().enumerate() {
            let authorized = replay
                .authorize(event_id, pdu)
                .unwrap_or_else(|error| panic!("event {index} ({event_id}): {error}"));
            replay.apply(event_id, pdu, authorized);
        }
        replay
    }
}

/// P1 check 0 (and the P2/P3 continuation): every fixture PDU passes
/// citations, base v12 auth and the Cygnus overlay through one entry point.
#[test]
fn p1_founding_flow_passes_the_combined_entry_point() {
    let pdus = fixture_pdus();
    let replay = Replay::run(&pdus);
    assert_eq!(replay.known.len(), pdus.len());
    assert_eq!(replay.context.creators.len(), 1);
    // The context tracks the same join rule and ACL as the selected state.
    let current =
        |event_type: &str| &replay.state_events[&(event_type.to_owned(), String::new())].1;
    assert_eq!(
        replay.context.join_rule.as_deref(),
        current("m.room.join_rules")["content"]["join_rule"].as_str()
    );
    assert_eq!(
        replay.context.server_acl,
        Some(validate_server_acl_content(&current("m.room.server_acl")["content"]).unwrap())
    );
}

/// The combined entry point recomputes the event ID before routing by type,
/// so no accepted event (epoch, seal or other) can be applied under another
/// ID. Event 8 is Alice's user epoch advancing to server B.
#[test]
fn combined_entry_point_rejects_a_mismatched_event_id() {
    let pdus = fixture_pdus();
    let replay = Replay::run(&pdus[..8]);
    let (epoch_id, epoch) = &pdus[8];
    assert!(matches!(
        replay.authorize(epoch_id, epoch),
        Ok(Authorized::Epoch(_))
    ));
    let (other_id, _) = &pdus[0];
    assert_eq!(
        replay.authorize(other_id, epoch).unwrap_err(),
        RezzyError::EventId {
            given: other_id.clone(),
            computed: epoch_id.clone(),
        }
    );
}

#[test]
fn combined_entry_point_rejects_a_seal_under_a_mismatched_event_id() {
    let mut seal = json!({
        "type": "m.room.server_seal",
        "sender": "~server",
        "state_key": "~server",
        "content": {"sealed_height": 1},
        "auth_events": []
    });
    cygnus_core::envelope::set_content_hash(&mut seal).unwrap();
    let seal_id = cygnus_core::envelope::event_id(&seal).unwrap();
    seal["event_id"] = seal_id.clone().into();
    let context = AuthContext::default();
    let state = RoomAuthState::default();
    let events = EventMap::new();
    // The computed-ID event is rejected before seal authorization because its
    // selected room state lacks the dependencies a seal must cite.
    assert_eq!(
        authorize_pdu(&seal, &seal_id, &context, &state, &events).unwrap_err(),
        RezzyError::Auth(
            "seal requires current m.room.server_epoch for ~server in state".to_owned()
        )
    );
    let other_id = "$different-id";
    assert_eq!(
        authorize_pdu(&seal, other_id, &context, &state, &events).unwrap_err(),
        RezzyError::EventId {
            given: other_id.to_owned(),
            computed: seal_id.clone(),
        }
    );
    let mut mismatched_embedded_id = seal;
    mismatched_embedded_id["event_id"] = "$embedded-mismatch".into();
    assert_eq!(
        authorize_pdu(&mismatched_embedded_id, &seal_id, &context, &state, &events).unwrap_err(),
        RezzyError::Parse("event_id must be present and match the supplied event ID".to_owned())
    );
}

/// A seal must cite the subject epoch, sender epoch and joined membership that
/// its Cygnus checks read, even when the caller's selected state contains them.
#[test]
fn seal_must_cite_the_state_its_checks_read() {
    let state_event = |event_type: &str, state_key: &str| {
        with_event_id(json!({
            "type": event_type,
            "state_key": state_key,
            "sender": state_key,
            "room_id": "!room",
            "depth": 1,
            "origin_server_ts": 1,
            "prev_events": [],
            "auth_events": [],
            "content": {}
        }))
    };
    let server = state_event("m.room.server_epoch", "~server");
    let user = state_event("m.room.user_epoch", CREATOR);
    let member = state_event("m.room.member", CREATOR);
    let server_id = server["event_id"].as_str().unwrap().to_owned();
    let user_id = user["event_id"].as_str().unwrap().to_owned();
    let member_id = member["event_id"].as_str().unwrap().to_owned();
    let state = RoomAuthState::from_state_events([
        (server_id, server),
        (user_id, user),
        (member_id, member),
    ])
    .unwrap();
    let seal = json!({
        "type": "m.room.server_seal",
        "sender": CREATOR,
        "state_key": "~server",
        "content": {"sealed_height": 1},
        "auth_events": []
    });
    let error = validate_auth_event_citations(&seal, &state, &EventMap::new()).unwrap_err();
    assert!(
        matches!(error, RezzyError::Auth(_)),
        "uncited state must fail: {error}"
    );
    assert!(error.to_string().contains("must cite"), "{error}");
}

#[test]
fn seal_requires_all_cited_state_to_be_present() {
    let state_event = |event_type: &str, state_key: &str| {
        with_event_id(json!({
            "type": event_type,
            "state_key": state_key,
            "sender": state_key,
            "room_id": "!room",
            "depth": 1,
            "origin_server_ts": 1,
            "prev_events": [],
            "auth_events": [],
            "content": {}
        }))
    };
    let server = state_event("m.room.server_epoch", "~server");
    let user = state_event("m.room.user_epoch", CREATOR);
    let server_id = server["event_id"].as_str().unwrap().to_owned();
    let user_id = user["event_id"].as_str().unwrap().to_owned();
    let state = RoomAuthState::from_state_events([
        (server_id.clone(), server.clone()),
        (user_id.clone(), user.clone()),
        // The sender's membership is deliberately absent.
    ])
    .unwrap();
    let mut server_event = adapter_event(&server).unwrap();
    server_event.event_id = server_id.clone();
    let mut user_event = adapter_event(&user).unwrap();
    user_event.event_id = user_id.clone();
    let events = EventMap::from([
        (server_id.clone(), server_event),
        (user_id.clone(), user_event),
    ]);
    let seal = json!({
        "type": "m.room.server_seal",
        "sender": CREATOR,
        "state_key": "~server",
        "content": {"sealed_height": 1},
        "auth_events": [server_id, user_id]
    });
    let error = validate_auth_event_citations(&seal, &state, &events).unwrap_err();
    assert!(
        matches!(error, RezzyError::Auth(_)),
        "missing state must fail: {error}"
    );
    assert!(error.to_string().contains("m.room.member"), "{error}");
}

/// A cited event must be stored under its own ID; otherwise a citation of
/// one event could be checked against another with the same state key.
#[test]
fn citation_filed_under_another_id_is_rejected() {
    let pdus = fixture_pdus();
    let (message_id, message) = &pdus[7];
    let mut replay = Replay::run(&pdus[..7]);
    let cited = message["auth_events"].as_array().unwrap()[0]
        .as_str()
        .unwrap()
        .to_owned();
    let other_id = "$different-event";
    let mut other = adapter_event(&member_event()).unwrap();
    other.event_id = other_id.to_owned();
    replay.known.insert(cited.clone(), other);
    assert_eq!(
        replay.authorize(message_id, message).unwrap_err(),
        RezzyError::Auth(format!(
            "auth event {cited} is filed under a different event ({other_id})"
        ))
    );
}

/// P4 check 21: once Alice's user epoch has been superseded, an event that
/// still cites her earlier epoch is rejected as stale before any Cygnus check.
#[test]
fn citing_a_superseded_user_epoch_is_stale() {
    let pdus = fixture_pdus();
    // Stop right after event 8 (Alice's user epoch advances to B), so her
    // membership is still current and only the epoch citation is stale.
    let replay = Replay::run(&pdus[..9]);
    // Message 7 was sent via A and cites Alice's genesis epoch (event 1).
    let (stale_epoch, _) = &pdus[1];
    let (message_id, message) = &pdus[7];
    assert!(message["auth_events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id.as_str() == Some(stale_epoch)));
    let error = replay.authorize(message_id, message).unwrap_err();
    assert_eq!(
        error,
        RezzyError::Auth(format!(
            "auth event {stale_epoch} is stale; current state is {}",
            pdus[8].0
        ))
    );
}

#[test]
fn combined_entry_point_reports_overlay_rejections() {
    let pdus = fixture_pdus();
    let replay = Replay::run(&pdus[..7]);
    // Edited content passes citations and base auth, then fails the Cygnus
    // content-hash check.
    let (message_id, message) = &pdus[7];
    replay.authorize(message_id, message).unwrap();
    let mut tampered = message.clone();
    tampered["content"]["body"] = Value::String("edited".to_owned());
    let error = replay.authorize(message_id, &tampered).unwrap_err();
    assert!(matches!(error, RezzyError::Cygnus(_)), "{error}");
}
