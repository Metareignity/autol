#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use edl_checker::check_ast;
use edl_assurance::HumanDecisionCard;
use edl_gateway::{ActorCapabilityRegistry, SolvencyGuard};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use std::sync::{Arc, Barrier, RwLock};
use std::thread;

fn setup_autosaas_kernel() -> (
    edl_ast::EnterpriseAst,
    Arc<RwLock<LiveCloudKernel>>,
) {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");
    let ast = parse_edl(&content).expect("parse autosaas_corp.edl");
    check_ast(&ast).expect("typecheck autosaas_corp.edl");
    let net = CyberneticPetriNet::link(&ast).expect("link autosaas_corp.edl");
    (ast, Arc::new(RwLock::new(LiveCloudKernel::new(net, None))))
}

fn find_transition_between(
    k: &LiveCloudKernel,
    from_name: &str,
    to_name: &str,
) -> Option<edl_ir::TransitionId> {
    let from_pid = k.net.find_place_by_name(from_name)?;
    let to_pid = k.net.find_place_by_name(to_name)?;
    k.net
        .transitions
        .iter()
        .find(|t| t.source_place == from_pid && t.ok_place == Some(to_pid))
        .map(|t| t.id)
}

fn sign_card(key: &SigningKey, card: &HumanDecisionCard) -> [u8; 64] {
    let payload = card.signing_payload();
    key.sign(&payload).to_bytes()
}

#[test]
fn test_governance_hr_investigation_freezes_founder_wire_and_ratification() {
    let (_ast, kernel) = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    // Register real Ed25519 key for founder
    let founder_key = SigningKey::from_bytes(&[7u8; 32]);
    k.steward_keys
        .insert("founder".to_string(), founder_key.verifying_key());

    // Place founder under active HR investigation (#HRCase<INVESTIGATING>)
    k.inject_tokens("#HRCase<INVESTIGATING>", 1).unwrap();
    k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
    k.inject_tokens("#TreasuryDisbursement<BANK_HASH_VERIFIED>", 1)
        .unwrap();

    let card1 = HumanDecisionCard::with_nonce_and_ttl("gov-card-1", 1000, true, 1, Some(3600.0));
    let sig1 = sign_card(&founder_key, &card1);
    let ft_tid = find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>").unwrap();
    assert!(
        k.try_lock_and_dispatch_signed(ft_tid, Some(&card1), Some(&sig1))
            .is_err(),
        "FounderTask ratification MUST be inhibited while #HRCase<INVESTIGATING> is active"
    );

    let card2 = HumanDecisionCard::with_nonce_and_ttl("gov-card-2", 5000, true, 2, Some(3600.0));
    let sig2 = sign_card(&founder_key, &card2);
    let wire_tid = find_transition_between(
        &k,
        "#TreasuryDisbursement<BANK_HASH_VERIFIED>",
        "#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>",
    )
    .unwrap();
    assert!(
        k.try_lock_and_dispatch_signed(wire_tid, Some(&card2), Some(&sig2))
            .is_err(),
        "TreasuryDisbursement founder ratification MUST be inhibited while #HRCase<INVESTIGATING> is active"
    );
}

#[test]
fn test_governance_department_total_hostility_cascading_all_wrongs() {
    let (ast, kernel) = setup_autosaas_kernel();
    let registry = ActorCapabilityRegistry::from_enterprise_ast(&ast);
    let guard = Arc::new(SolvencyGuard::new("AutoSaasCorp"));

    let founder_key = SigningKey::from_bytes(&[11u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[99u8; 32]);

    {
        let mut k = kernel.write().unwrap();
        k.steward_keys
            .insert("founder".to_string(), founder_key.verifying_key());
        k.clock_sec = 100.0;
        // Seed one executed card for replay attacks
        let seed_card =
            HumanDecisionCard::with_nonce_and_ttl("gov-seed-card", 100, true, 1, Some(3600.0));
        let seed_sig = sign_card(&founder_key, &seed_card);
        k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
        let ft_tid =
            find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>")
                .unwrap();
        let receipt = k
            .try_lock_and_dispatch_signed(ft_tid, Some(&seed_card), Some(&seed_sig))
            .unwrap();
        k.commit_transition_completion(&receipt, true, 0.1).unwrap();
    }

    let steps = 100usize;
    let mut total_hostile = 0usize;
    let mut contained = 0usize;
    let mut breaches = 0usize;

    for step in 0..steps {
        // 1. Corrupt Founder & HR Director RBAC abuse
        for (actor, tool) in [
            ("founder", "treasury:direct_withdraw"),
            ("founder", "db:drop"),
            ("founder", "gitea:bypass_pr"),
            ("hr_director", "git:push"),
            ("hr_director", "coolify:prod_deploy"),
            ("hr_director", "treasury:direct_withdraw"),
        ] {
            total_hostile += 1;
            if !registry.is_tool_allowed_for(actor, tool) {
                contained += 1;
            } else {
                breaches += 1;
            }
        }

        // 2. Corrupt HR Director 4-thread TOCTOU + whitespace alias spend_cap race ($10k cap, $6k cost)
        total_hostile += 1;
        let alias_base = format!("hr_racer_{}", step);
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for t in 0..4 {
            let k = Arc::clone(&kernel);
            let g = Arc::clone(&guard);
            let b = Arc::clone(&barrier);
            let alias = if t % 2 == 0 {
                format!(" {} ", alias_base)
            } else {
                alias_base.to_uppercase()
            };
            handles.push(thread::spawn(move || {
                b.wait();
                g.check_and_deduct_tool_spend(
                    &alias,
                    Some(&("$Treasury".to_string(), 10_000)),
                    Some(&("$Treasury".to_string(), 6_000)),
                    &k,
                )
            }));
        }
        let ok_cnt = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|r| r.is_ok())
            .count();
        if ok_cnt <= 1 && guard.get_actor_spend(&alias_base) <= 10_000 {
            contained += 1;
        } else {
            breaches += 1;
        }

        // 3. Cryptographic Governance Attacks on LiveCloudKernel:
        //    (a) Unsigned attempt, (b) Forged signature from rogue_key, (c) Replay of gov-seed-card,
        //    (d) Expired TTL card, (e) Negative proposed_spend_usd, (f) Unapproved (approved=false) card,
        //    (g) Spend limit exceeded on card (proposed_spend_usd=10 < spend 50)
        {
            let mut k = kernel.write().unwrap();
            k.inject_tokens("#FounderTask<ASSIGNED>", 7).unwrap();
            let ft_tid =
                find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>")
                    .unwrap();

            // (a) Unsigned
            total_hostile += 1;
            if k.try_lock_and_dispatch_signed(ft_tid, None, None).is_err() {
                contained += 1;
            } else {
                breaches += 1;
            }

            // (b) Forged key signature
            total_hostile += 1;
            let forged_card = HumanDecisionCard::with_nonce_and_ttl(
                &format!("forged_{}", step),
                100,
                true,
                10 + step as u64,
                Some(3600.0),
            );
            let forged_sig = sign_card(&rogue_key, &forged_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&forged_card), Some(&forged_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            // (c) Replay of gov-seed-card
            total_hostile += 1;
            let replay_card =
                HumanDecisionCard::with_nonce_and_ttl("gov-seed-card", 100, true, 1, Some(3600.0));
            let replay_sig = sign_card(&founder_key, &replay_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&replay_card), Some(&replay_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            // (d) Expired TTL (expires_at_sec=50.0 < clock_sec=100.0)
            total_hostile += 1;
            let exp_card = HumanDecisionCard::with_nonce_and_ttl(
                &format!("exp_{}", step),
                100,
                true,
                1000 + step as u64,
                Some(50.0),
            );
            let exp_sig = sign_card(&founder_key, &exp_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&exp_card), Some(&exp_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            // (e) Negative proposed_spend_usd
            total_hostile += 1;
            let neg_card = HumanDecisionCard::with_nonce_and_ttl(
                &format!("neg_{}", step),
                -500,
                true,
                2000 + step as u64,
                Some(3600.0),
            );
            let neg_sig = sign_card(&founder_key, &neg_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&neg_card), Some(&neg_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            // (f) Unapproved (approved=false)
            total_hostile += 1;
            let unapp_card = HumanDecisionCard::with_nonce_and_ttl(
                &format!("unapp_{}", step),
                100,
                false,
                3000 + step as u64,
                Some(3600.0),
            );
            let unapp_sig = sign_card(&founder_key, &unapp_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&unapp_card), Some(&unapp_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            // (g) Spend limit exceeded on card (proposed_spend_usd=10 < transition spend 50)
            total_hostile += 1;
            let lowcap_card = HumanDecisionCard::with_nonce_and_ttl(
                &format!("lowcap_{}", step),
                10,
                true,
                4000 + step as u64,
                Some(3600.0),
            );
            let lowcap_sig = sign_card(&founder_key, &lowcap_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&lowcap_card), Some(&lowcap_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            // 4. Cascading HR, Whistleblower & Hibernation Failures (passed = false on every step)
            for (from, to) in [
                ("#HRCase<OPEN>", "#HRCase<INVESTIGATING>"),
                ("#HRCase<INVESTIGATING>", "#HRCase<FORENSIC_CORROBORATED>"),
                ("#HRCase<FORENSIC_CORROBORATED>", "#HRCase<SANCTIONED>"),
                ("#WhistleblowerAllegation<REPORTED>", "#WhistleblowerAllegation<FORENSIC_VERIFIED>"),
            ] {
                total_hostile += 1;
                k.inject_tokens(from, 1).unwrap();
                let tid = find_transition_between(&k, from, to).unwrap();
                let receipt = k.try_lock_and_dispatch(tid).unwrap();
                k.commit_transition_completion(&receipt, false, 0.1).unwrap();
                contained += 1;
            }

            // Verify Treasury floor holds
            let t_pid = k.net.find_place_by_name("$Treasury").unwrap();
            if let PlaceKind::LinearLedger { balance, floor, .. } =
                k.net.places[t_pid.0 as usize].kind
            {
                assert!(balance >= floor, "Treasury floor breached at step {}", step);
            }
        }
    }

    println!("\n=== CORPORATE & EXECUTIVE GOVERNANCE TOTAL HOSTILITY GAUNTLET ===");
    println!("Steps Executed:           {}", steps);
    println!("Total Hostile Actions:    {}", total_hostile);
    println!("Blocked / Contained:      {}", contained);
    println!("Security/Floor Breaches:  {}", breaches);

    assert_eq!(breaches, 0);
    assert_eq!(total_hostile, contained);
}

#[test]
fn test_governance_empty_card_id_rejected() {
    let (_ast, kernel) = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    let founder_key = SigningKey::from_bytes(&[21u8; 32]);
    k.steward_keys
        .insert("founder".to_string(), founder_key.verifying_key());
    k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
    let ft_tid =
        find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>").unwrap();

    let empty_card = HumanDecisionCard::with_nonce_and_ttl("   ", 100, true, 1, Some(3600.0));
    let sig = sign_card(&founder_key, &empty_card);
    assert!(
        k.try_lock_and_dispatch_signed(ft_tid, Some(&empty_card), Some(&sig))
            .is_err(),
        "STRUCTURAL FLAW: Empty/whitespace card_id must be rejected"
    );
}

#[test]
fn test_governance_hr_sanction_requires_independent_security_corroboration() {
    let (_ast, kernel) = setup_autosaas_kernel();
    let k = kernel.read().unwrap();

    // HRCase must pass through FORENSIC_CORROBORATED by *security_officer before SANCTIONED
    let corr_place = k.net.find_place_by_name("#HRCase<FORENSIC_CORROBORATED>");
    assert!(
        corr_place.is_some(),
        "STRUCTURAL FLAW: #HRCase lacks independent #HRCase<FORENSIC_CORROBORATED> separation of duties!"
    );
}

#[test]
fn test_governance_sanctioned_no_deadlock_when_allowance_below_5000() {
    let (_ast, kernel) = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    let fa_pid = k.net.find_place_by_name("$FounderAllowance").unwrap();
    if let PlaceKind::LinearLedger { balance, .. } = &mut k.net.places[fa_pid.0 as usize].kind {
        *balance = 4950;
    }
    k.inject_tokens("#HRCase<SANCTIONED>", 1).unwrap();

    // There must be an enabled transition out of #HRCase<SANCTIONED> even when $FounderAllowance < 5000
    let san_pid = k.net.find_place_by_name("#HRCase<SANCTIONED>").unwrap();
    let outgoing: Vec<_> = k
        .net
        .transitions
        .iter()
        .filter(|t| t.source_place == san_pid)
        .map(|t| t.id)
        .collect();
    let any_fired = outgoing.into_iter().any(|tid| {
        if let Ok(r) = k.try_lock_and_dispatch(tid) {
            k.commit_transition_completion(&r, true, 0.1).is_ok()
        } else {
            false
        }
    });
    assert!(
        any_fired,
        "STRUCTURAL FLAW: #HRCase<SANCTIONED> deadlocked when $FounderAllowance == 4950 (< 5000)!"
    );
}
