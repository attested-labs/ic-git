//! The authority's methods as ingress messages (ic_git_common::ingress):
//! who may send each. A method without a line here is refused, and the
//! canister's tests hold the list to its `.did`.

use candid::Principal;
use ic_git_common::ingress::{Rule::{self, *}, CONSENT, MEMBER, QUERY_ONLY, READ, TENANT};

/// The git canister is a canister: its messages never come signed by a key.
const GIT: Rule = NotIngress("only the git canister may call this");

/// Cycles ride on a canister's call. A signed message carries none, so
/// one of these would credit nothing.
const WITH_CYCLES: Rule = NotIngress("a signed message carries no cycles to deposit; call it from a cycles wallet or another canister");

pub const RULES: &[(&str, Rule)] = &[
    // The git canister's messages.
    ("charge_push", GIT),
    ("stage_job", GIT),
    ("submit_job", GIT),
    ("notify", GIT),
    ("publish_git_record", GIT),
    ("publish_site_host_record", GIT),
    ("site_host_returned", GIT),
    ("charge_copy", GIT),
    // Deposits of attached cycles.
    ("deposit", WITH_CYCLES),
    ("deposit_for", WITH_CYCLES),
    // Operators. A controller is one, so the record a controller alone
    // publishes is here.
    ("registry_publish_canister", Operator),
    ("set_git_canister", Operator),
    ("top_up_git_canister", Operator),
    ("authorize", Operator),
    ("deauthorize", Operator),
    ("set_pricing", Operator),
    ("charge_rent_now", Operator),
    ("set_cycles_ledger", Operator),
    ("set_icp_ledgers", Operator),
    ("set_gas_ledger", Operator),
    ("gas_release_hold", Operator),
    ("gas_settle_hold", Operator),
    ("gas_resolve_failed", Operator),
    ("cycles_resolve_failed", Operator),
    ("gas_float_refresh", Operator),
    ("gas_refill_now", Operator),
    ("gas_credit_surplus", Operator),
    // The build spike's bench (canisters/authority/src/bench.rs): in a
    // build with the `bench` feature only, so a release has neither the
    // methods nor their rules.
    #[cfg(feature = "bench")]
    ("compile_wat", Operator),
    #[cfg(feature = "bench")]
    ("compile_wat_info", Operator),
    #[cfg(feature = "bench")]
    ("compile_lang", Operator),
    #[cfg(feature = "bench")]
    ("compile_lang_info", Operator),
    #[cfg(feature = "bench")]
    ("compile_lang_metered", Operator),
    #[cfg(feature = "bench")]
    ("measure_compile", Operator),
    #[cfg(feature = "bench")]
    ("compile_job_start", Operator),
    #[cfg(feature = "bench")]
    ("compile_job_step", Operator),
    #[cfg(feature = "bench")]
    ("compile_job_take", Operator),
    #[cfg(feature = "bench")]
    ("compile_module", Operator),
    #[cfg(feature = "bench")]
    ("link_module_objects", Operator),
    #[cfg(feature = "bench")]
    ("compile_and_link_info", Operator),
    #[cfg(feature = "bench")]
    ("set_compiler_workers", Operator),
    #[cfg(feature = "bench")]
    ("compile_distributed", Operator),
    #[cfg(feature = "bench")]
    ("compile_distributed_info", Operator),
    #[cfg(feature = "bench")]
    ("run_wasm", Operator),
    #[cfg(feature = "bench")]
    ("run_wat", Operator),
    ("evm_set_config", Operator),
    ("evm_set_fee_bounds", Operator),
    ("evm_set_fee_fallback", Operator),
    ("evm_address", Operator),
    ("evm_send", Operator),
    ("evm_deploy", Operator),
    ("evm_receipt", Operator),
    ("evm_reset_nonce", Operator),
    ("evm_set_registry", Operator),
    ("names_set_config", Operator),
    ("names_clear_config", Operator),
    ("feed_set_governor", Operator),
    ("feed_poll_governor", Operator),
    ("sol_set_config", Operator),
    ("sol_address", Operator),
    ("sol_balance", Operator),
    ("sol_send", Operator),
    ("sol_signature_status", Operator),
    // Tenants, each taken only from a caller it could be for (`standing`).
    // On a repo, named first: its owner, a member, or the one it is
    // offered to. The rest by the method: an account that covers the new
    // repo, a deposit of the caller's to finish, and a first deposit,
    // which is anyone's and one number.
    ("create_repo", TENANT),
    ("set_require_signed_push", MEMBER),
    ("deposit_from_cycles_ledger", TENANT),
    ("finish_cycles_deposit", TENANT),
    ("deposit_from_icp", TENANT),
    ("finish_icp_deposit", TENANT),
    ("deposit_gas", TENANT),
    ("withdraw_gas", TENANT),
    ("finish_gas_transfer", TENANT),
    ("add_member", MEMBER),
    ("remove_member", MEMBER),
    ("transfer_repo", MEMBER),
    ("accept_transfer", MEMBER),
    ("cancel_transfer", MEMBER),
    ("set_required_votes", MEMBER),
    ("cast_ballot", MEMBER),
    ("vote", MEMBER),
    ("propose_policy_change", MEMBER),
    ("create_app_canister", MEMBER),
    ("top_up_app_canister", MEMBER),
    ("govern_app_canister", MEMBER),
    ("set_wasm_deploy", MEMBER),
    ("set_deploy_mode", MEMBER),
    ("deploy_now", MEMBER),
    ("set_evm_deploy", MEMBER),
    ("set_site", MEMBER),
    ("reset_history", MEMBER),
    ("set_site_domains", MEMBER),
    ("set_site_host", MEMBER),
    ("evm_registry_publish", MEMBER),
    ("evm_registry_publish_site", MEMBER),
    // What a wallet asks before it signs.
    ("icrc21_canister_call_consent_message", CONSENT),
    // The queries answered as queries alone: lists, histories, scans and
    // HTTP, whose work grows with what the canister holds.
    ("http_request", QUERY_ONLY),
    ("get_mirrors_pending", QUERY_ONLY),
    ("pending_cycles_deposits", QUERY_ONLY),
    ("failed_cycles_deposits", QUERY_ONLY),
    ("get_gas_charges", QUERY_ONLY),
    ("gas_holds", QUERY_ONLY),
    ("get_gas_totals", QUERY_ONLY),
    ("get_gas_refills", QUERY_ONLY),
    ("pending_gas_transfers", QUERY_ONLY),
    ("failed_gas_transfers", QUERY_ONLY),
    ("pending_icp_deposits", QUERY_ONLY),
    ("failed_icp_deposits", QUERY_ONLY),
    ("my_repos", QUERY_ONLY),
    ("get_votes", QUERY_ONLY),
    ("get_policy_proposals", QUERY_ONLY),
    ("stranded_deposits", QUERY_ONLY),
    ("get_deploy_history", QUERY_ONLY),
    ("evm_deploy_history", QUERY_ONLY),
    ("registry_pending_records", QUERY_ONLY),
    // The queries of one record, which anyone may send as an update.
    ("dns_transform", READ),
    ("get_git_canister", READ),
    ("get_git_funding", READ),
    ("get_site_host_record", READ),
    ("cycle_balance", READ),
    ("list_authorized", READ),
    ("get_gas_ledger", READ),
    ("get_gas_account", READ),
    ("get_gas_float", READ),
    ("get_account", READ),
    ("get_repo_info", READ),
    ("get_pricing", READ),
    #[cfg(feature = "bench")]
    ("get_compiler_workers", READ),
    ("get_deploy_config", READ),
    ("get_deploy_status", READ),
    ("deploy_queue_len", READ),
    ("get_evm_deploy_config", READ),
    ("get_evm_deploy_status", READ),
    ("evm_get_config", READ),
    ("evm_next_nonce", READ),
    ("evm_get_registry", READ),
    ("names_get_config", READ),
    ("feed_governor", READ),
    ("sol_get_config", READ),
    ("icrc10_supported_standards", READ),
];

pub fn rule(method: &str) -> Option<Rule> {
    ic_git_common::ingress::find(RULES, method)
}

/// Has `who`, signed in and no operator, a part in `repo`, which a
/// `MEMBER` call names first? Its owner, a member, or the one it is
/// offered to (the kit's `Filter::member`). The method's own first
/// refusal, or wider: what is refused here the method would refuse.
pub fn member(method: &str, who: &Principal, repo: &str) -> Result<(), String> {
    if crate::tenancy::has_part(repo, who) {
        Ok(())
    } else {
        Err(format!("{method}: {who} has no part in a repo named {repo}"))
    }
}

/// Could this `TENANT` call be for `who`, who is signed in and no
/// operator? Asked once the message is otherwise taken (the kit's
/// `Filter::signed_in`). Each answer is the method's own first refusal,
/// or wider: what is refused here the method would refuse.
pub fn signed_in(method: &str, who: &Principal, arg: &[u8]) -> Result<(), String> {
    use ic_git_common::ingress::{first_text, MAX_DEPOSIT_ARG};
    let unread = || format!("{method}: the argument is not this call's");
    match method {
        "create_repo" => {
            let name = first_text(arg).ok_or_else(unread)?;
            if crate::tenancy::could_create(&name, who) {
                Ok(())
            } else {
                Err(format!("create_repo: the balance of {who} does not cover the creation fee; deposit first"))
            }
        }
        "deposit_from_cycles_ledger" | "deposit_from_icp" | "deposit_gas" => {
            if arg.len() <= MAX_DEPOSIT_ARG {
                Ok(())
            } else {
                Err(format!("{method}: the argument is {} bytes, and a call of it carries at most {MAX_DEPOSIT_ARG}", arg.len()))
            }
        }
        "finish_cycles_deposit" => {
            let (id,) = candid::decode_args::<(u64,)>(arg).map_err(|_| unread())?;
            if crate::ledger::is_depositor(id, who) {
                Ok(())
            } else {
                Err(format!("finish_cycles_deposit: {who} made no cycles deposit {id}"))
            }
        }
        "finish_icp_deposit" => {
            let (id,) = candid::decode_args::<(u64,)>(arg).map_err(|_| unread())?;
            if crate::icp::is_depositor(id, who) {
                Ok(())
            } else {
                Err(format!("finish_icp_deposit: {who} made no ICP deposit {id}"))
            }
        }
        "withdraw_gas" => {
            let (amount,) = candid::decode_args::<(candid::Nat,)>(arg).map_err(|_| unread())?;
            let amount = u128::try_from(amount.0).map_err(|_| "withdraw_gas: the amount is more than any balance holds".to_string())?;
            crate::gas::ledger().and_then(|ledger| crate::gas::covers(&ledger, who, amount)).map_err(|e| format!("withdraw_gas: {e}"))
        }
        "finish_gas_transfer" => {
            let (id,) = candid::decode_args::<(u64,)>(arg).map_err(|_| unread())?;
            if crate::gas::is_party(id, who) {
                Ok(())
            } else {
                Err(format!("finish_gas_transfer: {who} has no gas transfer {id}"))
            }
        }
        // A tenant's method with no answer here is taken from no one: the
        // tests hold every one to a line above.
        _ => Err(format!("{method}: no one has standing for this call")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenancy;
    use candid::encode_args;
    use ic_git_common::ingress::{take, Filter};

    /// This side's filter, with no operators: the canister's own adds
    /// them.
    struct Side;

    impl Filter for Side {
        fn rule(&self, method: &str) -> Option<Rule> {
            rule(method)
        }
        fn is_operator(&self, _who: &Principal) -> bool {
            false
        }
        fn signed_in(&self, method: &str, who: &Principal, arg: &[u8]) -> Result<(), String> {
            signed_in(method, who, arg)
        }
        fn member(&self, method: &str, who: &Principal, repo: &str) -> Result<(), String> {
            member(method, who, repo)
        }
    }

    fn standing(method: &str, who: &Principal, arg: &[u8]) -> Result<(), String> {
        take(&Side, method, who, arg)
    }

    fn p(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    /// Every tenant method has its answer, and it is no to a stranger:
    /// one who owns nothing, belongs to nothing and holds nothing.
    #[test]
    fn a_stranger_has_standing_for_a_first_deposit_alone() {
        let stranger = p(201);
        let mut pricing = tenancy::pricing();
        pricing.create_repo = 1;
        tenancy::set_pricing(pricing);
        for (method, _) in RULES.iter().filter(|(_, r)| matches!(*r, TENANT | MEMBER)) {
            let deposit = matches!(*method, "deposit_from_cycles_ledger" | "deposit_from_icp" | "deposit_gas");
            let arg = match *method {
                _ if deposit => encode_args((1u64,)).unwrap(),
                "finish_cycles_deposit" | "finish_icp_deposit" | "finish_gas_transfer" => encode_args((1u64,)).unwrap(),
                "withdraw_gas" => encode_args((candid::Nat::from(1u64),)).unwrap(),
                _ => encode_args(("no-such-repo",)).unwrap(),
            };
            assert_eq!(standing(method, &stranger, &arg).is_ok(), deposit, "{method}");
            // An argument that is not the call's is nobody's.
            assert!(deposit || standing(method, &stranger, b"junk").is_err(), "{method}");
        }
        let long = encode_args((1u64, vec![0u8; 100])).unwrap();
        assert!(standing("deposit_from_icp", &stranger, &long).is_err());
        // The others are not asked.
        assert_eq!(standing("get_pricing", &stranger, b""), Ok(()));
    }

    #[test]
    fn a_repos_own_people_have_standing_on_it() {
        let (owner, voter, next, other) = (p(202), p(203), p(204), p(205));
        use futures::executor::block_on;
        tenancy::credit(&owner, 10_000_000_000);
        block_on(tenancy::create_repo("ingress-part", &owner, false)).unwrap();
        block_on(tenancy::add_member("ingress-part", &owner, false, voter, tenancy::Role::Voter)).unwrap();
        block_on(tenancy::transfer_repo("ingress-part", &owner, false, next)).unwrap();
        let arg = encode_args(("ingress-part", "x")).unwrap();
        for who in [owner, voter, next] {
            assert_eq!(standing("cast_ballot", &who, &arg), Ok(()), "{who}");
        }
        let e = standing("cast_ballot", &other, &arg).unwrap_err();
        assert!(e.contains("has no part in a repo named ingress-part"), "{e}");
    }

    #[test]
    fn a_repo_is_created_by_an_account_that_covers_it() {
        let (rich, poor) = (p(206), p(207));
        let mut pricing = tenancy::pricing();
        pricing.create_repo = 1_000;
        tenancy::set_pricing(pricing);
        tenancy::credit(&rich, 1_000);
        tenancy::credit(&poor, 999);
        let arg = encode_args(("ingress-new",)).unwrap();
        assert_eq!(standing("create_repo", &rich, &arg), Ok(()));
        let e = standing("create_repo", &poor, &arg).unwrap_err();
        assert!(e.contains("does not cover the creation fee"), "{e}");
    }
}
