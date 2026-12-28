//! Read receipts on request (01 §4.6.1): one answer per request, `declined`
//! at a time fixed at delivery, author ignores stray answers.

use omxp::keys::KeyPair;
use omxp::model::{ReadReceipt, Receipt, ReceiptStatus};
use omxp::read_receipt::{
    AUTHOR_WAIT, DECISION_WINDOW, DECLINE_END, Inbox, MAX_OPEN, Outbox, ReadState,
};
use omxp::receipt::sign_receipt;
use omxp::testing::{Net, message};
use omxp::{now, parse_time, sha256_id};

const D: i64 = 1_797_066_000;
const MSG: &str = "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
const BOB: &str = "bob@b.test";

fn key() -> KeyPair {
    KeyPair::from_seed("b.test", "rcpt1", [7; 32])
}

fn at(r: &Receipt) -> i64 {
    parse_time(&r.at).unwrap()
}

#[test]
fn declined_time_is_drawn_at_delivery_and_bounded() {
    let k = key();
    for (random, want) in [
        (0, D + DECISION_WINDOW),
        (u64::MAX, D + DECISION_WINDOW + (u64::MAX % 172_801) as i64),
        (172_800, D + DECLINE_END),
    ] {
        let mut inbox = Inbox::default();
        assert!(inbox.on_delivered(MSG, BOB, "alice@a.test", D, random));
        // A "no" click is not an event: nothing is due before the drawn time.
        assert!(inbox.due(want - 1, &k).unwrap().is_empty());
        let due = inbox.due(want, &k).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(
            (due[0].status, at(&due[0])),
            (ReceiptStatus::Declined, want)
        );
        assert!(
            inbox.due(D + 10 * DECLINE_END, &k).unwrap().is_empty(),
            "exactly one answer"
        );
    }
}

#[test]
fn agreement_sends_displayed_once_and_only_in_window() {
    let k = key();
    let mut inbox = Inbox::default();
    inbox.on_delivered(MSG, BOB, "alice@a.test", D, 5);
    assert!(
        inbox.agree(MSG, "carol@b.test", D + 1, &k).is_err(),
        "no request for carol"
    );
    let r = inbox.agree(MSG, BOB, D + 60, &k).unwrap();
    assert_eq!((r.status, at(&r)), (ReceiptStatus::Displayed, D + 60));
    assert!(
        inbox.agree(MSG, BOB, D + 61, &k).is_err(),
        "second agreement"
    );
    assert!(
        inbox.due(D + DECLINE_END, &k).unwrap().is_empty(),
        "no declined after displayed"
    );

    let mut late = Inbox::default();
    late.on_delivered(MSG, BOB, "alice@a.test", D, 5);
    assert!(!late.can_agree(MSG, BOB, D + DECISION_WINDOW));
    assert!(late.agree(MSG, BOB, D + DECISION_WINDOW, &k).is_err());
    assert_eq!(late.due(D + DECLINE_END, &k).unwrap().len(), 1);
}

#[test]
fn requests_over_the_cap_are_declined_without_agreement() {
    let k = key();
    let mut inbox = Inbox::default();
    for i in 0..MAX_OPEN {
        assert!(inbox.on_delivered(&format!("m{i}"), BOB, "alice@a.test", D, 0));
    }
    assert!(!inbox.on_delivered("over", BOB, "alice@a.test", D, 0));
    assert!(!inbox.can_agree("over", BOB, D + 1));
    assert!(inbox.agree("over", BOB, D + 1, &k).is_err());
    assert!(
        inbox.on_delivered("same-domain", BOB, "mallory@a.test", D, 0),
        "cap is per author address, not domain"
    );
    // An agreement does not free a slot; time does.
    inbox.agree("m0", BOB, D + 1, &k).unwrap();
    assert!(!inbox.on_delivered("over2", BOB, "alice@a.test", D + 2, 0));
    assert!(inbox.on_delivered("later", BOB, "alice@a.test", D + DECLINE_END + 1, 0));
    // Over the cap still ends in exactly one declined at the drawn time.
    let due = inbox.due(D + DECLINE_END, &k).unwrap();
    for m in ["over", "over2", "same-domain"] {
        assert!(
            due.iter()
                .any(|r| r.message == m && r.status == ReceiptStatus::Declined),
            "{m}"
        );
    }
    assert!(!due.iter().any(|r| r.message == "m0"));
}

#[test]
fn author_accepts_one_answer_in_its_window() {
    let k = key();
    let delivered = sign_receipt(MSG, BOB, ReceiptStatus::Delivered, None, None, D, &k).unwrap();
    let answer = |s, t| sign_receipt(MSG, BOB, s, None, None, t, &k).unwrap();
    let mut out = Outbox::default();
    assert_eq!(
        out.on_update(&answer(ReceiptStatus::Displayed, D + 1)),
        Err("not-requested")
    );
    out.on_delivered(&delivered).unwrap();
    assert_eq!(out.state(MSG, BOB, D), Some(ReadState::Requested));
    assert_eq!(
        out.on_update(&answer(ReceiptStatus::Delivered, D + 1)),
        Err("not-an-answer")
    );
    assert_eq!(
        out.on_update(&answer(ReceiptStatus::Displayed, D + DECISION_WINDOW)),
        Err("outside-window")
    );
    assert_eq!(
        out.on_update(&answer(ReceiptStatus::Declined, D + DECLINE_END + 1)),
        Err("outside-window")
    );
    assert_eq!(
        out.on_update(&answer(ReceiptStatus::Declined, D + DECLINE_END)),
        Ok(())
    );
    assert_eq!(
        out.on_update(&answer(ReceiptStatus::Displayed, D + 5)),
        Err("answered")
    );
    assert_eq!(out.state(MSG, BOB, D), Some(ReadState::Declined));

    let mut silent = Outbox::default();
    silent.on_delivered(&delivered).unwrap();
    assert_eq!(
        silent.state(MSG, BOB, D + AUTHOR_WAIT - 1),
        Some(ReadState::Requested)
    );
    assert_eq!(
        silent.state(MSG, BOB, D + AUTHOR_WAIT),
        Some(ReadState::Declined)
    );
}

/// End to end: the request travels in the signed message, the receiver
/// registers it at commit and later owes exactly one answer.
#[tokio::test]
async fn receiver_schedules_answer_at_commit() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let mut asked = message("alice@a.test", BOB, now());
    asked.read_receipt = Some(ReadReceipt::Requested);
    let (id, _) = a.server.send(asked).await.unwrap();
    let (plain, _) = a
        .server
        .send(message("alice@a.test", BOB, now()))
        .await
        .unwrap();
    let t = now();
    assert!(
        b.server.agree_read_receipt(&plain, BOB, t).await.is_err(),
        "no request, no displayed"
    );
    assert_eq!(
        a.server.read_state("alice@a.test", &plain, BOB, t),
        None,
        "nothing asked for the plain message"
    );
    b.server.tick(t + DECLINE_END + 60).await.unwrap();
    assert_eq!(
        a.server.read_state("alice@a.test", &id, BOB, t),
        Some(ReadState::Declined),
        "one declined for the request"
    );
}

#[test]
fn no_can_become_yes_but_sent_answers_are_final() {
    let k = key();
    let mut inbox = Inbox::default();
    inbox.on_delivered(MSG, BOB, "alice@a.test", D, 5);
    // A "no" in the client sends nothing: agreeing on the last second works.
    let last = D + DECISION_WINDOW - 1;
    assert_eq!(
        inbox.agree(MSG, BOB, last, &k).unwrap().status,
        ReceiptStatus::Displayed
    );
    assert!(inbox.agree(MSG, BOB, last, &k).is_err(), "yes is final");

    let mut declined = Inbox::default();
    declined.on_delivered(MSG, BOB, "alice@a.test", D, 0);
    assert_eq!(declined.due(D + DECISION_WINDOW, &k).unwrap().len(), 1);
    assert!(
        !declined.can_agree(MSG, BOB, D + 1),
        "sent declined is final"
    );
}

mod mutual {
    use super::*;
    use omxp::model::{ConsentState, KeyUse, Message, Policy};
    use omxp::read_receipt::{ANSWER_AFTER_DATE, MAX_NAMED, Mutual, sign_consent, verify_consent};
    use serde_json::{Value, json};

    const ALICE: &str = "alice@a.test";
    const CAROL: &str = "carol@b.test";
    const DAVE: &str = "dave@b.test";
    const EVE: &str = "eve@e.test";
    const THREAD: &str = "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d";

    fn domain(who: &str) -> &str {
        &who[who.find('@').unwrap() + 1..]
    }

    fn keys(domain: &str) -> KeyPair {
        KeyPair::insecure_test_key(domain, "rcpt1")
    }

    fn policy(domain: &str) -> Policy {
        let mut p: Policy = serde_json::from_value(json!({
            "omxp": 1, "domain": domain, "endpoint": format!("https://mx.{domain}/omxp/v1"),
            "stage": "coexist", "maxAge": 604800, "issued": "2026-12-01T00:00:00Z",
            "keys": [], "signatures": [],
        }))
        .unwrap();
        p.keys = keys(domain).policy_keys(&[KeyUse::Receipt]);
        p
    }

    fn statement(round: &str, who: &str, state: ConsentState) -> Value {
        sign_consent(THREAD, round, who, state, &keys(domain(who))).unwrap()
    }

    fn on(round: &str, who: &str) -> Value {
        statement(round, who, ConsentState::On)
    }

    fn off(round: &str, who: &str) -> Value {
        statement(round, who, ConsentState::Off)
    }

    /// Takes a statement as a receiving server does, after verifying it.
    fn give(view: &mut Mutual, c: &Value) -> Result<(), &'static str> {
        let who = c["participant"].as_str().unwrap();
        view.on_consent(&verify_consent(c, &policy(domain(who))).unwrap())
    }

    fn msg(from: &str, to: &[&str], date: i64) -> Message {
        let mut m = message(from, to[0], date);
        m.cc = Some(
            to[1..]
                .iter()
                .map(|a| serde_json::from_value(json!({ "address": a })).unwrap())
                .collect(),
        );
        m
    }

    fn ask(from: &str, to: &[&str], date: i64, consents: Vec<Value>) -> Message {
        let mut m = msg(from, to, date);
        m.read_receipt = Some(ReadReceipt::Requested);
        m.read_consents = (!consents.is_empty()).then_some(consents);
        m
    }

    /// Feeds a message and its statements, as a receiving server does.
    /// Returns the message ID.
    fn take(view: &mut Mutual, m: &Message) -> String {
        let id = sha256_id(&m.to_bytes());
        view.on_message(&id, m);
        for c in m.read_consents.iter().flatten() {
            let _ = give(view, c);
        }
        id
    }

    #[test]
    fn group_thread_answers_go_to_members_only() {
        let bk = keys("b.test");
        // Alice asks bob, carol and dave: the request starts round r1 and is
        // her consent; it carries no `on` of hers.
        let m1 = ask(ALICE, &[BOB, CAROL, DAVE], D, vec![]);
        let mut views: Vec<Mutual> = [BOB, CAROL, DAVE, ALICE]
            .iter()
            .map(|me| Mutual::new(THREAD, me))
            .collect();
        let r1 = take(&mut views[0], &m1);
        for v in &mut views[1..] {
            take(v, &m1);
        }
        assert_eq!(views[3].round(), Some(r1.as_str()), "asking joins");
        // Before anyone agreed there are no mutual answers; statements of
        // others do not make anyone a member either.
        assert!(views[0].audience(&r1, &m1).is_empty());
        assert_eq!(give(&mut views[0], &on(&r1, CAROL)), Err("other-round"));
        // Bob and carol agree by hand; dave does not.
        for v in &mut views[..2] {
            assert_eq!(v.agree(&r1), Some(r1.clone()));
        }
        for v in &mut views {
            for who in [BOB, CAROL] {
                let _ = give(v, &on(&r1, who));
            }
        }
        assert_eq!(views[2].round(), None, "dave takes part in no round");
        assert_eq!(
            views[0].members().into_iter().collect::<Vec<_>>(),
            [ALICE, BOB, CAROL]
        );
        // A later message without a request: bob answers alice and carol.
        let mut m2 = msg(ALICE, &[BOB, CAROL, DAVE], D + 100);
        m2.read_consents = Some(vec![on(&r1, ALICE), on(&r1, BOB), on(&r1, CAROL)]);
        let mut id2 = String::new();
        for v in &mut views {
            id2 = take(v, &m2);
        }
        assert_eq!(views[0].audience(&id2, &m2), [ALICE, CAROL]);
        assert!(
            views[2].audience(&id2, &m2).is_empty(),
            "dave gives nothing"
        );

        let mut inbox = Inbox::default();
        assert!(inbox.open_mutual(&id2, BOB, &m2, D + 101, 9, &views[0]));
        assert!(inbox.display(&id2, BOB, D + 200, &bk).unwrap().is_some());
        assert_eq!(inbox.answer_to(&id2, BOB), [ALICE, CAROL]);
        assert!(inbox.display(&id2, BOB, D + 300, &bk).unwrap().is_none());
        let r = sign_receipt(
            &id2,
            BOB,
            ReceiptStatus::Displayed,
            None,
            None,
            D + 200,
            &bk,
        )
        .unwrap();
        assert_eq!(views[1].on_answer(&id2, &m2, &r), Ok(()));
        assert_eq!(views[1].on_answer(&id2, &m2, &r), Err("answered"));
        assert_eq!(views[2].on_answer(&id2, &m2, &r), Err("not-a-member"));
        assert_eq!(views[3].on_answer(&id2, &m2, &r), Ok(()), "alice, author");

        // A message from dave: members still see each other, dave does not.
        let m3 = msg(DAVE, &[ALICE, BOB, CAROL], D + 400);
        let id3 = take(&mut views[0], &m3);
        assert_eq!(views[0].audience(&id3, &m3), [ALICE, CAROL]);

        // Not read inside 3 days: one declined at the drawn time, to all.
        let mut idle = Inbox::default();
        idle.open_mutual(&id2, BOB, &m2, D, 0, &views[0]);
        assert!(
            idle.display(&id2, BOB, D + DECISION_WINDOW, &bk)
                .unwrap()
                .is_none()
        );
        let due = idle.due(D + DECISION_WINDOW, &bk).unwrap();
        assert_eq!(due[0].status, ReceiptStatus::Declined);
        assert_eq!(idle.answer_to(&id2, BOB), [ALICE, CAROL]);
    }

    #[test]
    fn copied_thread_ids_and_forged_consent_do_not_join() {
        // Eve's request with the copied thread ID arrives before alice's.
        let mut bob = Mutual::new(THREAD, BOB);
        let early = take(&mut bob, &ask(EVE, &[BOB, ALICE], D - 60, vec![]));
        let r1 = take(&mut bob, &ask(ALICE, &[BOB], D, vec![]));
        // Bob agrees to alice's request: it alone seeds his round.
        assert_eq!(bob.agree(&r1), Some(r1.clone()));
        assert_eq!(give(&mut bob, &on(&r1, EVE)), Err("not-participant"));
        assert_eq!(give(&mut bob, &on(&early, EVE)), Err("other-round"));
        assert_eq!(bob.members().into_iter().collect::<Vec<_>>(), [ALICE, BOB]);
        // Agreeing to eve's request now is one-way only.
        assert_eq!(bob.agree(&early), None);
        assert_eq!(bob.round(), Some(r1.as_str()));
        // Alice's domain cannot consent for bob's domain.
        let forged = sign_consent(THREAD, &r1, BOB, ConsentState::On, &keys("a.test")).unwrap();
        assert!(verify_consent(&forged, &policy("b.test")).is_err());
        assert!(verify_consent(&forged, &policy("a.test")).is_err());
        let mut tampered = on(&r1, BOB);
        tampered["participant"] = json!(CAROL);
        assert!(verify_consent(&tampered, &policy("b.test")).is_err());
        let mut moved = on(&r1, BOB);
        moved["round"] = json!(early);
        assert!(verify_consent(&moved, &policy("b.test")).is_err());
        // Wrapped originals and actors: the parser refuses consents with actor.
        let mut acted = msg(ALICE, &[BOB], D);
        acted.read_consents = Some(vec![on(&r1, ALICE)]);
        acted.actor = Some(vec![
            serde_json::from_value(json!({ "type": "human", "address": "sam@a.test", "onBehalfOf": ALICE, "grant": "g_1" }))
                .unwrap(),
        ]);
        assert!(Message::parse(&acted.to_bytes()).is_err());
    }

    #[test]
    fn ending_stops_answers_for_everyone() {
        let bk = keys("b.test");
        let mut bob = Mutual::new(THREAD, BOB);
        let r1 = take(&mut bob, &ask(ALICE, &[BOB, CAROL], D, vec![]));
        bob.agree(&r1).unwrap();
        give(&mut bob, &on(&r1, CAROL)).unwrap();
        let plain = msg(ALICE, &[BOB, CAROL], D + 10);
        let p = take(&mut bob, &plain);
        let requested = ask(ALICE, &[BOB, CAROL], D + 20, vec![on(&r1, ALICE)]);
        let q = take(&mut bob, &requested);
        let mut inbox = Inbox::default();
        assert!(inbox.open_mutual(&p, BOB, &plain, D, 0, &bob));
        assert!(inbox.open_mutual(&q, BOB, &requested, D, 0, &bob));
        // Carol ends it; her `off` counts because she is a member.
        give(&mut bob, &off(&r1, CAROL)).unwrap();
        assert!(bob.ended() && bob.audience(&p, &plain).is_empty());
        assert_eq!(bob.asking(), None, "a new request starts a new round");
        inbox.end_round(&r1);
        assert!(inbox.display(&p, BOB, D + 1, &bk).unwrap().is_none());
        assert!(!inbox.can_agree(&p, BOB, D + 1));
        assert_eq!(inbox.answer_to(&q, BOB), [ALICE], "request stays one-way");
        assert!(inbox.agree(&q, BOB, D + 1, &bk).is_ok());
        let due = inbox.due(D + DECLINE_END, &bk).unwrap();
        assert_eq!(due.len(), 1, "plain ends in declined");
        assert_eq!(due[0].message, p);
        assert_eq!(
            inbox.answer_to(&p, BOB),
            [ALICE, CAROL],
            "declined goes to the whole audience"
        );
        // A displayed after the end is ignored; a declined is not.
        let r = |s| sign_receipt(&p, CAROL, s, None, None, D + 15, &bk).unwrap();
        assert_eq!(
            bob.on_answer(&p, &plain, &r(ReceiptStatus::Displayed)),
            Err("ended")
        );
        assert_eq!(
            bob.on_answer(&p, &plain, &r(ReceiptStatus::Declined)),
            Ok(())
        );
        // Agreeing to a request of the ended round is one-way only.
        assert_eq!(bob.agree(&q), None);
        // An `off` from someone who never agreed changes nothing.
        let mut other = Mutual::new(THREAD, BOB);
        let r1 = take(&mut other, &ask(ALICE, &[BOB, CAROL], D, vec![]));
        other.agree(&r1).unwrap();
        give(&mut other, &off(&r1, CAROL)).unwrap();
        assert!(other.active(), "carol was never a member");
    }

    #[test]
    fn a_new_request_restarts_with_new_consent_only() {
        let bk = keys("b.test");
        let mut bob = Mutual::new(THREAD, BOB);
        let r1 = take(&mut bob, &ask(ALICE, &[BOB, CAROL], D, vec![]));
        bob.agree(&r1).unwrap();
        give(&mut bob, &on(&r1, CAROL)).unwrap();
        give(&mut bob, &off(&r1, ALICE)).unwrap();
        assert!(bob.ended());
        // Bob asks again: no `on` of his in it, so it starts round r2.
        assert_eq!(bob.asking(), None);
        let m5 = ask(BOB, &[ALICE, CAROL], D + 3600, vec![]);
        let r2 = take(&mut bob, &m5);
        assert_eq!(bob.round(), Some(r2.as_str()));
        assert!(!bob.ended() && !bob.active(), "nobody agreed in r2 yet");
        // Old statements replayed into r2 count for nothing.
        for c in [on(&r1, ALICE), on(&r1, CAROL), off(&r1, ALICE)] {
            assert_eq!(give(&mut bob, &c), Err("other-round"));
        }
        assert!(!bob.ended() && !bob.active());
        // Alice agrees anew: r2 runs between bob and alice only.
        give(&mut bob, &on(&r2, ALICE)).unwrap();
        assert!(bob.active());
        assert_eq!(bob.members().into_iter().collect::<Vec<_>>(), [ALICE, BOB]);
        assert_eq!(
            bob.asking(),
            Some(r2.as_str()),
            "bob's next request joins r2"
        );
        let mut m6 = msg(ALICE, &[BOB, CAROL], D + 7200);
        m6.read_consents = Some(vec![on(&r2, ALICE)]);
        let id6 = take(&mut bob, &m6);
        assert_eq!(bob.audience(&id6, &m6), [ALICE]);
        // Messages of r1 are not part of r2.
        assert!(
            bob.audience(&r1, &ask(ALICE, &[BOB, CAROL], D, vec![]))
                .is_empty()
        );
        let mut inbox = Inbox::default();
        assert!(inbox.open_mutual(&id6, BOB, &m6, D + 7201, 0, &bob));
        inbox.end_round(&r1);
        assert!(
            inbox.display(&id6, BOB, D + 7300, &bk).unwrap().is_some(),
            "ending r1 again does not touch r2"
        );
        // The old round cannot be joined again.
        let late = ask(ALICE, &[BOB], D + 7400, vec![on(&r1, ALICE)]);
        let late_id = take(&mut bob, &late);
        assert_eq!(bob.agree(&late_id), None);
    }

    #[test]
    fn large_groups_and_unnamed_recipients_get_no_mutual_answers() {
        let mut bob = Mutual::new(THREAD, BOB);
        let r1 = take(&mut bob, &ask(ALICE, &[BOB], D, vec![]));
        bob.agree(&r1).unwrap();
        let many: Vec<String> = (0..MAX_NAMED).map(|i| format!("u{i}@b.test")).collect();
        let mut to: Vec<&str> = vec![BOB];
        to.extend(many.iter().map(String::as_str));
        let big = msg(ALICE, &to, D + 1);
        let small = msg(ALICE, &[BOB], D + 2);
        let hidden = msg(ALICE, &[CAROL], D + 3);
        let ids: Vec<String> = [&big, &small, &hidden]
            .iter()
            .map(|m| take(&mut bob, m))
            .collect();
        assert!(bob.audience(&ids[0], &big).is_empty(), "21 named addresses");
        assert_eq!(bob.audience(&ids[1], &small), [ALICE]);
        assert!(
            bob.audience(&ids[2], &hidden).is_empty(),
            "bob not in to/cc"
        );
        // Agreement applies to the future only: earlier requests stay as they were.
        let mut idle = Mutual::new(THREAD, BOB);
        let earlier = take(&mut idle, &small);
        let mut inbox = Inbox::default();
        assert!(!inbox.open_mutual(&earlier, BOB, &small, D, 0, &idle));
        assert!(
            inbox
                .display(&earlier, BOB, D + 1, &keys("b.test"))
                .unwrap()
                .is_none()
        );
        // Requested, but no mutual audience: nothing opens, so display never
        // answers; the caller registers the plain request instead.
        let asked = ask(ALICE, &[BOB], D + 4, vec![]);
        let a = take(&mut idle, &asked);
        assert!(!inbox.open_mutual(&a, BOB, &asked, D, 0, &idle));
        assert!(inbox.answer_to(&a, BOB).is_empty());
        assert!(
            inbox
                .display(&a, BOB, D + 1, &keys("b.test"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn replies_from_outsiders_join_no_one() {
        // Bob asked alice; eve learned a message ID, the thread ID, the round
        // and the addresses from a forward.
        let mut alice = Mutual::new(THREAD, ALICE);
        let m1 = ask(BOB, &[ALICE, CAROL], D, vec![]);
        let r1 = take(&mut alice, &m1);
        alice.agree(&r1).unwrap();
        assert!(alice.active());
        // Eve replies to the known ID with her own `on` and a request.
        let mut m = ask(EVE, &[ALICE, BOB], D + 10, vec![on(&r1, EVE)]);
        m.in_reply_to = Some(vec![r1.clone()]);
        let id = take(&mut alice, &m);
        assert_eq!(give(&mut alice, &on(&r1, EVE)), Err("not-participant"));
        assert!(
            alice.audience(&id, &m).is_empty(),
            "no mutual request for eve's message"
        );
        // Bob's displayed for eve's message does not count either.
        let r = sign_receipt(
            &id,
            BOB,
            ReceiptStatus::Displayed,
            None,
            None,
            D + 20,
            &keys("b.test"),
        )
        .unwrap();
        assert_eq!(alice.on_answer(&id, &m, &r), Err("not-participant"));
        // Once a participant names eve, she is invited and her kept `on` counts.
        take(&mut alice, &msg(BOB, &[ALICE, EVE], D + 30));
        assert!(alice.members().contains(EVE));
        assert_eq!(give(&mut alice, &on(&r1, EVE)), Ok(()));
    }

    #[test]
    fn mutual_requests_over_the_cap_open_no_fan_out() {
        let mut bob = Mutual::new(THREAD, BOB);
        let r1 = take(&mut bob, &ask(ALICE, &[BOB, CAROL], D, vec![]));
        bob.agree(&r1).unwrap();
        give(&mut bob, &on(&r1, CAROL)).unwrap();
        let mut inbox = Inbox::default();
        for i in 0..MAX_OPEN {
            let m = msg(ALICE, &[BOB, CAROL], D + 1 + i as i64);
            let id = take(&mut bob, &m);
            assert!(inbox.open_mutual(&id, BOB, &m, D, 0, &bob));
        }
        let over = msg(ALICE, &[BOB, CAROL], D - 1);
        let o = take(&mut bob, &over);
        assert!(!inbox.open_mutual(&o, BOB, &over, D, 0, &bob));
        assert!(inbox.answer_to(&o, BOB).is_empty(), "no answer to anyone");
        // With a request only the author's one-way request remains.
        let asked = ask(ALICE, &[BOB, CAROL], D - 2, vec![on(&r1, ALICE)]);
        let a = take(&mut bob, &asked);
        assert!(!inbox.open_mutual(&a, BOB, &asked, D, 0, &bob));
        assert!(!inbox.on_delivered(&a, BOB, ALICE, D, 0));
        assert_eq!(inbox.answer_to(&a, BOB), [ALICE]);
        let due = inbox.due(D + DECLINE_END, &keys("b.test")).unwrap();
        assert!(due.iter().any(|r| r.message == a));
        assert!(!due.iter().any(|r| r.message == o));
    }

    #[test]
    fn new_round_request_from_non_member_is_one_way() {
        let mut bob = Mutual::new(THREAD, BOB);
        let r1 = take(&mut bob, &ask(ALICE, &[BOB, DAVE], D, vec![]));
        bob.agree(&r1).unwrap();
        assert!(bob.active());
        // Dave, a participant who never agreed, asks without an `on`: that
        // starts a new round and must not get bob's read time.
        let asked = ask(DAVE, &[BOB, ALICE], D + 10, vec![]);
        let a = take(&mut bob, &asked);
        assert!(bob.audience(&a, &asked).is_empty());
        let mut inbox = Inbox::default();
        assert!(!inbox.open_mutual(&a, BOB, &asked, D + 10, 0, &bob));
        assert!(inbox.on_delivered(&a, BOB, DAVE, D + 10, 0));
        assert!(
            inbox
                .display(&a, BOB, D + 11, &keys("b.test"))
                .unwrap()
                .is_none()
        );
        assert_eq!(inbox.answer_to(&a, BOB), [DAVE], "one-way, by hand only");
        // A request of a member in the running round still opens one.
        let ok = ask(ALICE, &[BOB, DAVE], D + 20, vec![on(&r1, ALICE)]);
        let o = take(&mut bob, &ok);
        assert!(inbox.open_mutual(&o, BOB, &ok, D + 20, 0, &bob));
        assert_eq!(inbox.answer_to(&o, BOB), [ALICE]);
    }

    #[test]
    fn lone_round_does_not_block() {
        // Alice asked, nobody agreed; later bob asks anew.
        let ma = ask(ALICE, &[BOB], D, vec![]);
        let mb = ask(BOB, &[ALICE], D + 10, vec![]);
        let (mut alice, mut bob) = (Mutual::new(THREAD, ALICE), Mutual::new(THREAD, BOB));
        let ra = take(&mut alice, &ma);
        take(&mut bob, &ma);
        let rb = take(&mut alice, &mb);
        take(&mut bob, &mb);
        assert_eq!(bob.round(), Some(rb.as_str()));
        // Alice's lone round A does not block: she leaves it for B and
        // signs her `off` for A, which goes to A's participants.
        assert_eq!(alice.agree(&rb), Some(rb.clone()));
        give(&mut bob, &on(&rb, ALICE)).unwrap();
        let _ = give(&mut bob, &off(&ra, ALICE));
        assert!(alice.active() && bob.active());
        // A later agreement to the dead round A is one-way only.
        assert_eq!(bob.agree(&ra), None);
        assert_eq!(alice.agree(&ra), None, "a left round is never joined again");
        // A round with another member still blocks other rounds.
        let mc = ask(CAROL, &[ALICE, BOB], D + 20, vec![]);
        let rc = take(&mut alice, &mc);
        assert_eq!(alice.agree(&rc), None);
    }

    #[test]
    fn parallel_rounds_race_ends_both() {
        // Alice and bob ask at the same time, each starting a round, and each
        // agrees to the other's: both leave their lone round with an `off`.
        let ma = ask(ALICE, &[BOB], D, vec![]);
        let mb = ask(BOB, &[ALICE], D, vec![]);
        let (mut alice, mut bob) = (Mutual::new(THREAD, ALICE), Mutual::new(THREAD, BOB));
        let ra = take(&mut alice, &ma);
        let rb = take(&mut bob, &mb);
        take(&mut alice, &mb);
        take(&mut bob, &ma);
        assert_eq!(alice.agree(&rb), Some(rb.clone()));
        assert_eq!(bob.agree(&ra), Some(ra.clone()));
        for c in [on(&rb, BOB), off(&rb, BOB)] {
            let _ = give(&mut alice, &c);
        }
        for c in [on(&ra, ALICE), off(&ra, ALICE)] {
            let _ = give(&mut bob, &c);
        }
        // Both rounds ended: nothing leaks, and the next request runs.
        assert!(alice.ended() && bob.ended());
        assert_eq!(alice.asking(), None);
        let mc = ask(ALICE, &[BOB], D + 10, vec![]);
        let rc = take(&mut alice, &mc);
        take(&mut bob, &mc);
        assert_eq!(bob.agree(&rc), Some(rc.clone()));
        give(&mut alice, &on(&rc, BOB)).unwrap();
        assert!(alice.active() && bob.active());
    }

    #[test]
    fn joining_seed_does_not_vouch_for_copied_consent() {
        // X (eve) got alice's `on` for r1 from the thread; she joins r1 and
        // sends bob a request with her own `on` and a copy of alice's.
        let r1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let asked = ask(EVE, &[BOB, ALICE], D, vec![on(r1, EVE), on(r1, ALICE)]);
        let mut bob = Mutual::new(THREAD, BOB);
        let s = take(&mut bob, &asked);
        assert_eq!(bob.agree(&s), Some(r1.to_string()));
        assert_eq!(bob.members().into_iter().collect::<Vec<_>>(), [BOB, EVE]);
        assert_eq!(bob.audience(&s, &asked), [EVE]);
        // Alice's own domain confirms in a receipts body: now she counts.
        let c = verify_consent(&on(r1, ALICE), &policy("a.test")).unwrap();
        bob.on_body_consent(&c).unwrap();
        assert_eq!(
            bob.members().into_iter().collect::<Vec<_>>(),
            [ALICE, BOB, EVE]
        );
    }

    #[test]
    fn statements_with_malformed_thread_or_round_are_refused() {
        let (k, p) = (keys("b.test"), policy("b.test"));
        let st = |thread: &str, round: &str| {
            sign_consent(thread, round, BOB, ConsentState::On, &k).unwrap()
        };
        assert!(verify_consent(&st(THREAD, MSG), &p).is_ok());
        assert!(verify_consent(&st("t_short", MSG), &p).is_err());
        assert!(verify_consent(&st(THREAD, &"x".repeat(1000)), &p).is_err());
    }

    #[test]
    fn long_running_and_ended_rounds_are_pruned() {
        let mut bob = Mutual::new(THREAD, BOB);
        let r1 = take(&mut bob, &ask(ALICE, &[BOB], D, vec![]));
        bob.agree(&r1).unwrap();
        // Once bob has a round, a stranger copying the thread ID is not logged.
        let eve = take(&mut bob, &msg(EVE, &[BOB], D + 1));
        assert!(!bob.has(&eve));
        let plain: Vec<String> = (0..50)
            .map(|n| take(&mut bob, &msg(ALICE, &[BOB], D + 10 + n)))
            .collect();
        let adds = take(&mut bob, &msg(ALICE, &[BOB, CAROL], D + 100));
        let late = D + 100 + ANSWER_AFTER_DATE + 1;
        assert!(!bob.prune(D + 100), "nothing old yet");
        assert!(bob.prune(late));
        assert!(
            bob.has(&r1) && bob.has(&adds),
            "the seed and who adds participants stay"
        );
        assert!(plain.iter().all(|id| !bob.has(id)));
        // Carol is still a participant: her `on` counts.
        assert_eq!(give(&mut bob, &on(&r1, CAROL)), Ok(()));
        assert_eq!(
            bob.members().into_iter().collect::<Vec<_>>(),
            [ALICE, BOB, CAROL]
        );
        // An ended round whose messages are all that old goes away entirely.
        give(&mut bob, &off(&r1, ALICE)).unwrap();
        assert!(bob.prune(late) && bob.is_empty());
    }
}
