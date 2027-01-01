//! Per-user app canisters (docs/TENANCY.md, phase 3).
//!
//! An app deployed to the IC should run in a canister its owner controls, so
//! the cycles it burns are the owner's in the ordinary way -- topped up from a
//! wallet, visible in the NNS dapp -- and never metered by ic-git. This module
//! creates that canister from the owner's prepaid balance, with the owner and
//! this canister as controllers (this canister must stay one to install
//! code from the deploy queue), and records it on the repo so
//! `set_wasm_deploy(repo, "app", path)` can target it by name.
//!
//! The balance is debited before the management-canister call and refunded
//! if the call fails, so a tenant is never charged for a canister that does
//! not exist.

use crate::tenancy;
use candid::{CandidType, Principal};
use ic_dev_kit_rs::intercanister;
use serde::Deserialize;

/// Below this the creation fee would eat most of the deposit.
pub const MIN_CREATE_CYCLES: u64 = 1_000_000_000_000;

#[derive(CandidType)]
struct CanisterSettings {
    controllers: Option<Vec<Principal>>,
}

#[derive(CandidType)]
struct CreateCanisterArgs {
    settings: Option<CanisterSettings>,
    sender_canister_version: Option<u64>,
}

#[derive(CandidType, Deserialize)]
struct CreateCanisterReply {
    canister_id: Principal,
}

/// The management canister's `{ canister_id }` argument (`deposit_cycles`
/// here and in funding.rs).
#[derive(CandidType)]
pub(crate) struct CanisterIdArg {
    pub(crate) canister_id: Principal,
}

#[derive(CandidType)]
struct UpdateSettingsArgs {
    canister_id: Principal,
    settings: CanisterSettings,
    sender_canister_version: Option<u64>,
}

thread_local! {
    /// The repos whose app canister a call is creating or changing the
    /// controllers of. Heap: an upgrade ends every call.
    static APP_BUSY: std::cell::RefCell<std::collections::BTreeSet<String>> = const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// A repo's turn to create its app canister or change its controllers,
/// given back when dropped. Until 2026-12 two creations could be in flight
/// at once, both past the check that the repo had none: each paid for a
/// canister, and the later to land replaced the earlier on the repo -- one
/// the repo may have been governed with meanwhile, so it ended governed
/// with a canister its owner still controlled.
fn app_turn(repo: &str) -> Result<crate::turn::Keyed, String> {
    crate::turn::Keyed::take(&APP_BUSY, repo).ok_or_else(|| format!("another call is creating {repo}'s app canister or changing its controllers; try again once it ends"))
}

/// Controllers: the owner and this canister.
pub async fn create_app_canister(
    repo: &str,
    who: &Principal,
    operator: bool,
    cycles: u64,
) -> Result<Principal, String> {
    let m = tenancy::can_admin(repo, who, operator)?;
    if let Some(existing) = m.app_canister {
        return Err(format!("repo {repo} already has an app canister: {existing}"));
    }
    if cycles < MIN_CREATE_CYCLES {
        return Err(format!("attach at least {MIN_CREATE_CYCLES} cycles"));
    }
    let _turn = app_turn(repo)?;
    let owner = m.owner.unwrap_or(*who);
    let payer = tenancy::charge_action(repo, cycles, "create app canister")?;
    let me = ic_cdk::api::canister_self();
    let reply: Result<CreateCanisterReply, String> = intercanister::call_with_payment(
        Principal::management_canister(),
        "create_canister",
        (CreateCanisterArgs {
            settings: Some(CanisterSettings {
                controllers: Some(vec![owner, me]),
            }),
            sender_canister_version: None,
        },),
        cycles as u128,
    )
    .await;
    match reply {
        Ok(r) => {
            // Another creation may have recorded one while this awaited:
            // this one is not the repo's then, and stays as made.
            tenancy::set_app_canister(repo, r.canister_id).map_err(|e| {
                format!(
                    "{e}. The canister this call created, {}, is not the repo's: its controllers are \
                     {owner} and this canister, and it holds the cycles it was made with",
                    r.canister_id
                )
            })?;
            // The repo may have changed owner while this awaited: the
            // controllers follow it, as on any change of owner.
            tenancy::app_made_for(repo, owner);
            drop(_turn);
            settle_app_controllers(repo).await?;
            Ok(r.canister_id)
        }
        Err(e) => {
            tenancy::refund_action(payer, cycles);
            Err(format!("create_canister: {e}"))
        }
    }
}

/// Move `cycles` from the owner's balance into the repo's app canister.
pub async fn top_up_app_canister(
    repo: &str,
    who: &Principal,
    operator: bool,
    cycles: u64,
) -> Result<(), String> {
    let m = tenancy::can_admin(repo, who, operator)?;
    let target = m
        .app_canister
        .ok_or_else(|| format!("repo {repo} has no app canister; call create_app_canister"))?;
    let payer = tenancy::charge_action(repo, cycles, "top up app canister")?;
    let sent: Result<(), String> = intercanister::call_with_payment(
        Principal::management_canister(),
        "deposit_cycles",
        (CanisterIdArg {
            canister_id: target,
        },),
        cycles as u128,
    )
    .await;
    if let Err(e) = sent {
        tenancy::refund_action(payer, cycles);
        return Err(format!("deposit_cycles: {e}"));
    }
    Ok(())
}

/// Govern the repo's app canister (docs/GOVERNANCE.md, section 2): make
/// this canister its only controller, removing the owner, and lock the
/// repo's policy. One-way: from here the canister's code changes only by an
/// approved commit's deploy, and nothing but such a deploy can give control
/// back. Owner only, and only with votes required; refused when there is no
/// app canister. Free: the one management call costs this canister nothing
/// worth metering, and the step should not fail for want of a balance.
pub async fn govern_app_canister(repo: &str, who: &Principal) -> Result<Principal, String> {
    let _turn = app_turn(repo)?;
    // The flag goes on before the await, so the policy is locked while the
    // controller call is in flight: nothing can move the repo out from
    // under the lock (required votes to 0, a transfer, a second govern)
    // between the check and the controllers changing. Off again only if
    // the call fails, with the canister as it was.
    let target = tenancy::mark_governed(repo, who)?;
    let me = ic_cdk::api::canister_self();
    let done: Result<(), String> = intercanister::call(
        Principal::management_canister(),
        "update_settings",
        (UpdateSettingsArgs {
            canister_id: target,
            settings: CanisterSettings {
                controllers: Some(vec![me]),
            },
            sender_canister_version: None,
        },),
    )
    .await;
    if let Err(e) = done {
        tenancy::unmark_governed(repo);
        return Err(format!("update_settings: {e}"));
    }
    Ok(target)
}

/// The repo changed owner (`tenancy::accept_transfer`, an operator taking
/// it over): its app canister's controllers follow, to the new owner and
/// this canister, so the previous owner keeps no hand in the backend the
/// repo deploys and the new owner has one. Owed until the management
/// canister has taken it; the new owner's `accept_transfer` asks again.
/// Nothing for a repo without an app canister, or a governed one, whose
/// canister's only controller is this one. Until 2026-12 the previous
/// owner stayed a controller of it.
pub async fn settle_app_controllers(repo: &str) -> Result<(), String> {
    let Some((app, owner)) = tenancy::app_handover_owed(repo) else {
        return Ok(());
    };
    let _turn = app_turn(repo)?;
    let me = ic_cdk::api::canister_self();
    let done: Result<(), String> = intercanister::call(
        Principal::management_canister(),
        "update_settings",
        (UpdateSettingsArgs {
            canister_id: app,
            settings: CanisterSettings {
                controllers: Some(vec![owner, me]),
            },
            sender_canister_version: None,
        },),
    )
    .await;
    match done {
        Ok(()) => {
            tenancy::app_handover_done(repo, app, owner);
            Ok(())
        }
        Err(e) => Err(format!(
            "{repo} is {owner}'s, but its app canister {app} still has its previous controllers \
             (update_settings: {e}); {owner} calls accept_transfer again to finish"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_call_at_a_time_creates_or_hands_over_a_repos_app_canister() {
        let first = app_turn("t-app-turn").unwrap();
        let e = app_turn("t-app-turn").err().unwrap();
        assert!(e.contains("another call"), "{e}");
        assert!(app_turn("t-app-turn-other").is_ok(), "another repo's is its own");
        drop(first);
        assert!(app_turn("t-app-turn").is_ok());
    }
}
