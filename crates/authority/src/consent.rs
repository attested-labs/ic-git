//! The authority's consent messages (ic_git_common::consent): every call
//! the console makes that the authority decides -- deposits, repos and
//! their members, ballots, deploy and site configs, publishes. A method
//! absent here is not the authority's; the canister asks its other side,
//! if it has one, and refuses otherwise.

use crate::tenancy::{PolicyChange, Vote};
use candid::Principal;
use ic_git_common::consent::{args, unavailable, Icrc21Error};

/// A commit as a consent message names it: whole. A ballot is on one
/// commit, and the id is all that says which; the first 12 characters,
/// which these messages showed until 2026-11, are 48 bits, few enough
/// that a second commit can be made to begin with them, and the signer
/// who read them could not tell the two apart. The same goes for the
/// principals of a policy change, once cut to 11 characters. An id the
/// call would refuse is not described.
fn whole_commit(method: &str, commit: &str) -> Result<String, Icrc21Error> {
    ic_git_types::oid::parse_oid(commit)
        .map(|oid| ic_git_types::oid::oid_hex(&oid))
        .map_err(|e| unavailable(method, e))
}

/// The text for `method` called with the candid-encoded `arg`, or `None`
/// for a method that is not the authority's.
pub fn describe(method: &str, arg: &[u8]) -> Option<Result<String, Icrc21Error>> {
    let m = method;
    Some(match method {
        "deposit_from_cycles_ledger" => args::<(u64,)>(arg, m).map(|(amount,)| {
            format!(
                "Deposit {} into your ic-git balance, taken from the allowance you approved \
                 on the cycles ledger. The ledger's fee comes out of this amount.",
                cycles(amount)
            )
        }),
        "finish_cycles_deposit" => args::<(u64,)>(arg, m).map(|(id,)| {
            format!(
                "Finish pending cycles deposit {id}: repeat its transfer on the cycles ledger, \
                 which the ledger takes only once, and credit the cycles to the depositor."
            )
        }),
        "deposit_from_icp" => args::<(u64,)>(arg, m).map(|(e8s,)| {
            format!(
                "Deposit {} into your ic-git balance, taken from the allowance you approved on \
                 the ICP ledger (plus its {} fee). The ICP goes to the cycles minting canister, \
                 and you are credited the cycles it converts it to at the current rate.",
                icp(e8s),
                icp(crate::icp::ICP_FEE)
            )
        }),
        "finish_icp_deposit" => args::<(u64,)>(arg, m).map(|(id,)| {
            format!(
                "Finish pending ICP deposit {id}: complete its transfer to the cycles minting \
                 canister if that did not go through, then convert it to cycles and credit \
                 them to the depositor."
            )
        }),
        "deposit_gas" => args::<(candid::Nat,)>(arg, m).and_then(|(amount,)| {
            let (ledger, amount) = gas_amount(m, amount)?;
            Ok(format!(
                "Deposit {} into your ic-git gas balance, taken from the allowance you approved \
                 on its ledger {ledger} (plus that ledger's fee). ic-git spends it on the gas of \
                 the EVM transactions it sends for you, and you can withdraw what is left.",
                crate::gas::amount_text(&ledger, amount)
            ))
        }),
        "withdraw_gas" => args::<(candid::Nat,)>(arg, m).and_then(|(amount,)| {
            let (ledger, amount) = gas_amount(m, amount)?;
            Ok(format!(
                "Withdraw {} from your ic-git gas balance to your own account on its ledger \
                 {ledger}. The ledger's fee comes out of this amount.",
                crate::gas::amount_text(&ledger, amount)
            ))
        }),
        "finish_gas_transfer" => args::<(u64,)>(arg, m).map(|(id,)| {
            format!(
                "Finish pending gas transfer {id}: repeat its transfer on the gas ledger, which \
                 the ledger takes only once, and settle the gas balance it is for."
            )
        }),
        "create_repo" => args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Create the repository \"{repo}\" on ic-git. You become its owner, and the \
                 creation fee is charged to your ic-git balance."
            )
        }),
        "create_app_canister" => args::<(String, u64)>(arg, m).map(|(repo, amount)| {
            format!(
                "Create an app canister for \"{repo}\" with {} from your ic-git balance. \
                 You and ic-git will both control it; ic-git installs what the repository \
                 deploys into it.",
                cycles(amount)
            )
        }),
        "top_up_app_canister" => args::<(String, u64)>(arg, m)
            .map(|(repo, amount)| format!("Send {} from your ic-git balance to the app canister of \"{repo}\".", cycles(amount))),
        "govern_app_canister" => args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "GOVERN the app canister of \"{repo}\": ic-git becomes its ONLY controller and you \
                 are removed, so its code changes only by a commit the voters approve. The required \
                 votes, the voters, the owner and the deploy config become votes too, and required \
                 votes can no longer be 0. THIS CANNOT BE UNDONE."
            )
        }),
        "propose_policy_change" => args::<(String, PolicyChange, Vote, Option<String>)>(arg, m).map(|(repo, change, decision, reason)| {
            let what = match &change {
                PolicyChange::RequiredVotes { k } => format!("require {k} approval{} per commit", if *k == 1 { "" } else { "s" }),
                PolicyChange::AddVoter { principal } => format!("add {principal} as a voter"),
                PolicyChange::RemoveVoter { principal } => format!("remove voter {principal}"),
                PolicyChange::Transfer { new_owner } => format!("offer the repository to {new_owner} as its new owner"),
                PolicyChange::WasmDeploy { target, source_path } => format!("deploy \"{source_path}\" to canister {target}"),
                PolicyChange::DeployMode { mode } => match mode.as_str() {
                    "reinstall" => "set the install mode to REINSTALL, which WIPES ALL STATE of the target on every deploy".to_string(),
                    other => format!("set the install mode to \"{other}\""),
                },
                PolicyChange::EvmDeploy { source_path, gas_limit } => {
                    format!("deploy \"{source_path}\" as a contract on the EVM chain, with a gas limit of {gas_limit}, its gas paid from the owner's gas balance")
                }
                PolicyChange::SiteRoot { root } if root.trim_matches('/').is_empty() => "serve the repository's site from the root of its approved commits".to_string(),
                PolicyChange::SiteRoot { root } => format!("serve the repository's site from \"{root}\" in its approved commits"),
            };
            let because = match reason.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
                Some(r) => format!(" Reason: {r}"),
                None => String::new(),
            };
            match decision {
                Vote::Approve => format!(
                    "Approve a policy change on \"{repo}\": {what}. It applies once approvals minus \
                     objections reach the required votes.{because}"
                ),
                Vote::Reject => format!("Reject the policy change on \"{repo}\": {what}.{because}"),
                Vote::Object => format!(
                    "Object to the policy change on \"{repo}\": {what}. It then needs one more approval \
                     than usual, and the other voters see why.{because}"
                ),
            }
        }),
        "add_member" => args::<(String, Principal, String)>(arg, m).map(|(repo, who, role)| match role.as_str() {
            "writer" => format!(
                "Add {who} to \"{repo}\" as a writer: they will be able to push, mint push tokens, and \
                 configure what the repository deploys and serves."
            ),
            // A voter's ballots are on the policy too, its owner among it,
            // not only on commits (until 2026-12 this named commits alone).
            "voter" => format!(
                "Add {who} to \"{repo}\" as a voter. While it requires votes, their ballots count toward \
                 which of its commits it deploys and serves as its site, and toward changes of its \
                 policy: the votes required, who votes, who owns it, and what it deploys and serves. \
                 A change applies once approvals minus objections reach the required votes."
            ),
            _ => format!("Add {who} to \"{repo}\" as a {role}: they will be able to hold that role."),
        }),
        "transfer_repo" => args::<(String, Principal)>(arg, m).map(|(repo, who)| {
            format!(
                "Offer \"{repo}\" to {who}. If they accept, they own it and pay for it, and you \
                 lose every right you have over it, control of its app canister included. Nothing \
                 changes until they do."
            )
        }),
        "accept_transfer" => args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Become the owner of \"{repo}\": its rent and its pushes and deploys are paid from \
                 your ic-git balance, and the gas of its EVM transactions from your gas balance, \
                 and its members keep their roles. You take the previous owner's place as a \
                 controller of its app canister. Its deploy may install into canisters you \
                 control."
            )
        }),
        "cancel_transfer" => args::<(String,)>(arg, m)
            .map(|(repo,)| format!("Withdraw the offer of \"{repo}\" to a new owner. Its owner stays as it is.")),
        "remove_member" => args::<(String, Principal)>(arg, m)
            .map(|(repo, who)| format!("Remove {who} from \"{repo}\". They lose every role they held there.")),
        "set_require_signed_push" => args::<(String, bool)>(arg, m).map(|(repo, on)| {
            if on {
                format!(
                    "Require every push to \"{repo}\" to be signed: a push with a push token \
                     that is not bound to an SSH key will be refused."
                )
            } else {
                format!("Stop requiring signed pushes to \"{repo}\": any valid push token can push.")
            }
        }),
        "set_required_votes" => args::<(String, u32)>(arg, m).map(|(repo, k)| {
            if k == 0 {
                format!("Let pushes to \"{repo}\" deploy without any approvals.")
            } else {
                format!(
                    "Require {k} approval{} from the voters of \"{repo}\" before a pushed \
                     commit is deployed or served as its site. A site served today goes \
                     down until a commit is approved.",
                    if k == 1 { "" } else { "s" }
                )
            }
        }),
        "vote" => args::<(String, String, bool)>(arg, m).and_then(|(repo, commit, approve)| {
            let commit = whole_commit(m, &commit)?;
            Ok(if approve {
                format!("Approve commit {commit} in \"{repo}\" for deployment and for serving as its site.")
            } else {
                rejection(&commit, &repo)
            })
        }),
        "cast_ballot" => (|| {
            let (repo, commit, decision, reason): (String, String, Vote, Option<String>) = args(arg, m)?;
            let commit = whole_commit(m, &commit)?;
            // Describe only a ballot the call would accept: an objection
            // has a reason, and no reason is longer than the call allows.
            let reason = crate::tenancy::ballot_reason(decision, reason).map_err(|e| unavailable(m, e))?;
            // The reason is the signer's own words, shown back verbatim: it
            // is what the other voters will read.
            let because = match reason {
                Some(r) => format!(" Reason: {r}"),
                None => String::new(),
            };
            Ok(match decision {
                Vote::Approve => format!(
                    "Approve commit {commit} in \"{repo}\" for deployment and for serving as its site.{because}"
                ),
                Vote::Reject => format!("{}{because}", rejection(&commit, &repo)),
                Vote::Object => format!(
                    "Object to commit {commit} in \"{repo}\": it needs one more approval than \
                     usual to deploy or to be served as the site, and the other voters see why.{because}"
                ),
            })
        })(),
        "set_wasm_deploy" => args::<(String, String, String)>(arg, m).map(|(repo, target, path)| {
            let into = if target == "app" {
                "its app canister".to_string()
            } else {
                format!("canister {target}")
            };
            format!("On every push to \"{repo}\", build or install {path} from the pushed commit into {into}.")
        }),
        "set_deploy_mode" => args::<(String, String)>(arg, m).map(|(repo, mode)| match mode.as_str() {
            "reinstall" => format!(
                "Set deploys of \"{repo}\" to REINSTALL. Every deploy will WIPE ALL STATE in \
                 the target canister before installing. This stays in force until set back \
                 to upgrade."
            ),
            "upgrade" => format!(
                "Set deploys of \"{repo}\" to upgrade: the target canister keeps its state \
                 across deploys."
            ),
            other => format!("Set the deploy mode of \"{repo}\" to \"{other}\"."),
        }),
        "deploy_now" => args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Deploy \"{repo}\" now, without a push: its newest approved commit, or its \
                 deploy-branch tip if it needs no votes. Each configured leg runs and is charged \
                 to your ic-git balance; an EVM leg deploys a NEW contract even if one is \
                 already on chain, and its gas is held from your gas balance until it is mined, \
                 then what it cost, with ic-git's markup, is taken."
            )
        }),
        "set_site" => args::<(String, String)>(arg, m).map(|(repo, root)| {
            let from = if root.is_empty() {
                "the repository root".to_string()
            } else {
                format!("its directory {root}/")
            };
            format!(
                "Serve \"{repo}\" as a website at /site/{repo}/, from {from} in the newest \
                 commit on its deploy branch that has the approvals the repo requires (the \
                 tip, when none are required)."
            )
        }),
        "set_site_domains" => args::<(String, Vec<String>)>(arg, m).map(|(repo, domains)| {
            // What the owner pays; an operator's call is free.
            const FEE: &str = "A push's base fee is charged to the owner's ic-git balance.";
            if domains.is_empty() {
                format!("Serve the website of \"{repo}\" at no domain of its own any more: only at /site/{repo}/. {FEE}")
            } else {
                // As the git side will keep them: lowercase, no trailing dot.
                let at = domains
                    .iter()
                    .map(|d| format!("https://{}/", ic_git_types::domains::normalize(d)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "Serve the website of \"{repo}\" at {at}, as well as at /site/{repo}/. Each domain the \
                     site does not have yet needs a DNS TXT record at _ic-git.<domain> that reads \
                     \"{repo}\", which this canister looks up, and whose lookups are charged to the \
                     owner's ic-git balance too. A domain another site here holds moves to this one \
                     with that record, and is that site's no more. A domain reaches it only once its \
                     DNS names this canister and the Internet Computer's boundary nodes have \
                     registered it. {FEE}"
                )
            }
        }),
        "set_site_host" => args::<(String, bool)>(arg, m).map(|(repo, on)| {
            if on {
                format!(
                    "Serve the website of \"{repo}\" from a canister of its own as well, at an origin \
                     no other site shares, which this canister's git side creates and alone controls. \
                     Its creation and its first cycles, {} trillion, are charged to the owner's ic-git \
                     balance, and after that its top-ups and each byte of the site copied to it, at the \
                     price of a byte pushed.",
                    ic_git_types::git_side::SITE_HOST_CYCLES as f64 / 1e12
                )
            } else {
                format!(
                    "Delete the canister that serves the website of \"{repo}\" at an origin of its own; \
                     the cycles it holds go back to the owner's ic-git balance, up to what the owner paid \
                     for it. The site is still served at /site/{repo}/."
                )
            }
        }),
        "evm_registry_publish_site" => args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Publish a provenance record for the site of \"{repo}\" to the EVM registry: \
                 the commit and the hash of the page it serves. The EVM action fee is charged \
                 to your ic-git balance, and the transaction's gas, with ic-git's markup, to \
                 your gas balance."
            )
        }),
        _ => return None,
    })
}

/// The gas ledger in force and an amount on it, or why a gas call would
/// be refused, so it is not described.
fn gas_amount(method: &str, amount: candid::Nat) -> Result<(Principal, u128), Icrc21Error> {
    let amount = u128::try_from(amount.0).map_err(|_| unavailable(method, "the amount is more than any balance holds".into()))?;
    let ledger = crate::gas::ledger().map_err(|e| unavailable(method, e))?;
    Ok((ledger, amount))
}

/// e8s as ICP, to 8 places with trailing zeros dropped: "1.5 ICP".
fn icp(e8s: u64) -> String {
    let frac = format!("{:08}", e8s % 100_000_000);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{} ICP", e8s / 100_000_000)
    } else {
        format!("{}.{frac} ICP", e8s / 100_000_000)
    }
}

/// Cycles for a person: T with three decimals from 10 B up, B with one
/// decimal from 1 B, M below. Integer arithmetic only, so 2 T is "2.000 T".
fn cycles(n: u64) -> String {
    const T: u64 = 1_000_000_000_000;
    const B: u64 = 1_000_000_000;
    const M: u64 = 1_000_000;
    if n >= 10 * B {
        format!("{}.{:03} T cycles", n / T, (n % T) / B)
    } else if n >= B {
        format!("{}.{} B cycles", n / B, (n % B) / (B / 10))
    } else {
        format!("{} M cycles", n / M)
    }
}

/// What a rejection does, for both calls that cast one. A ballot replaces
/// the caller's earlier one, so a rejection from someone who had objected
/// takes the objection's -1 away, and the commit can pass on the spot. The
/// message is built from the arguments alone and cannot know which ballot
/// is on record, so every rejection says it.
fn rejection(commit: &str, repo: &str) -> String {
    format!(
        "Reject commit {commit} in \"{repo}\": do not count you as approving it. This \
         replaces any earlier ballot of yours. If you had objected, the objection is \
         withdrawn, and the commit may then be deployed and served as the site."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use candid::encode_args;
    use ic_git_common::consent::ErrorInfo;

    fn text(method: &str, arg: Vec<u8>) -> Result<String, Icrc21Error> {
        describe(method, &arg).unwrap_or_else(|| panic!("{method} is the authority's"))
    }

    /// A ballot's message names its commit whole, and one whose commit
    /// is no id (a short one, as the messages used to show) has none.
    #[test]
    fn a_ballot_is_described_by_its_whole_commit_or_not_at_all() {
        let whole = "0123456789ABCDEF0123456789abcdef01234567";
        let said = text("vote", encode_args(("ic-vote", whole, true)).unwrap()).unwrap();
        assert!(said.contains(&format!("commit {} in", whole.to_lowercase())), "{said}");
        for short in ["0123456789ab", "0123456789ab...", ""] {
            assert!(matches!(text("vote", encode_args(("ic-vote", short, true)).unwrap()), Err(Icrc21Error::ConsentMessageUnavailable(_))), "{short:?}");
            assert!(
                matches!(text("cast_ballot", encode_args(("ic-vote", short, Vote::Approve, None::<String>)).unwrap()), Err(Icrc21Error::ConsentMessageUnavailable(_))),
                "{short:?}"
            );
        }
    }

    #[test]
    fn every_console_method_has_a_message_with_its_arguments_in_it() {
        let p = Principal::from_text("3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe").unwrap();
        let cases: Vec<(&str, Vec<u8>, &[&str])> = vec![
            ("deposit_from_cycles_ledger", encode_args((2_100_000_000_000u64,)).unwrap(), &["2.100 T cycles", "allowance"]),
            ("deposit_from_icp", encode_args((150_000_000u64,)).unwrap(), &["Deposit 1.5 ICP", "0.0001 ICP fee", "cycles minting canister"]),
            ("deposit_from_icp", encode_args((2_000_000u64,)).unwrap(), &["Deposit 0.02 ICP"]),
            ("finish_icp_deposit", encode_args((42u64,)).unwrap(), &["pending ICP deposit 42", "credit them to the depositor"]),
            ("finish_cycles_deposit", encode_args((44u64,)).unwrap(), &["pending cycles deposit 44", "only once"]),
            ("finish_gas_transfer", encode_args((43u64,)).unwrap(), &["pending gas transfer 43", "only once"]),
            ("create_repo", encode_args(("ic-vote",)).unwrap(), &["\"ic-vote\"", "owner"]),
            ("create_app_canister", encode_args(("ic-vote", 1_000_000_000_000u64)).unwrap(), &["1.000 T cycles", "both control"]),
            ("top_up_app_canister", encode_args(("ic-vote", 500_000_000_000u64)).unwrap(), &["0.500 T cycles", "app canister"]),
            ("set_require_signed_push", encode_args(("ic-vote", true)).unwrap(), &["Require every push", "refused"]),
            ("set_require_signed_push", encode_args(("ic-vote", false)).unwrap(), &["Stop requiring"]),
            ("add_member", encode_args(("ic-vote", p, "voter")).unwrap(), &["Add 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe to", "as a voter", "which of its commits it deploys and serves", "who votes, who owns it", "approvals minus objections"]),
            ("remove_member", encode_args(("ic-vote", p)).unwrap(), &["Remove 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe from", "every role"]),
            ("transfer_repo", encode_args(("ic-vote", p)).unwrap(), &["Offer \"ic-vote\" to 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe.", "control of its app canister", "Nothing changes until"]),
            ("accept_transfer", encode_args(("ic-vote",)).unwrap(), &["Become the owner", "your ic-git balance", "your gas balance", "canisters you control", "controller of its app canister"]),
            ("cancel_transfer", encode_args(("ic-vote",)).unwrap(), &["Withdraw the offer"]),
            ("set_required_votes", encode_args(("ic-vote", 2u32)).unwrap(), &["Require 2 approvals"]),
            ("set_required_votes", encode_args(("ic-vote", 0u32)).unwrap(), &["without any approvals"]),
            ("vote", encode_args(("ic-vote", "0123456789abcdef0123456789abcdef01234567", true)).unwrap(), &["Approve commit 0123456789abcdef0123456789abcdef01234567 in"]),
            ("vote", encode_args(("ic-vote", "0123456789abcdef0123456789abcdef01234567", false)).unwrap(), &["Reject commit 0123456789abcdef0123456789abcdef01234567 in", "not count you", "objection is withdrawn", "may then be deployed"]),
            ("cast_ballot", encode_args(("ic-vote", "0123456789abcdef0123456789abcdef01234567", Vote::Approve, None::<String>)).unwrap(), &["Approve commit 0123456789abcdef0123456789abcdef01234567 in"]),
            ("cast_ballot", encode_args(("ic-vote", "0123456789abcdef0123456789abcdef01234567", Vote::Reject, None::<String>)).unwrap(), &["Reject commit 0123456789abcdef0123456789abcdef01234567 in", "not count you", "objection is withdrawn", "may then be deployed"]),
            ("cast_ballot", encode_args(("ic-vote", "0123456789abcdef0123456789abcdef01234567", Vote::Object, Some("skips the schema migration"))).unwrap(), &["Object to commit 0123456789abcdef0123456789abcdef01234567 in", "one more approval", "Reason: skips the schema migration"]),
            ("govern_app_canister", encode_args(("ic-vote",)).unwrap(), &["GOVERN", "ONLY controller", "CANNOT BE UNDONE"]),
            ("propose_policy_change", encode_args(("ic-vote", PolicyChange::RequiredVotes { k: 2 }, Vote::Approve, None::<String>)).unwrap(), &["Approve a policy change", "require 2 approvals", "applies once"]),
            ("propose_policy_change", encode_args(("ic-vote", PolicyChange::AddVoter { principal: p }, Vote::Object, Some("not reviewed yet"))).unwrap(), &["Object to the policy change", "add 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe as a voter", "Reason: not reviewed yet"]),
            ("propose_policy_change", encode_args(("ic-vote", PolicyChange::DeployMode { mode: "reinstall".into() }, Vote::Approve, None::<String>)).unwrap(), &["REINSTALL", "WIPES ALL STATE"]),
            ("propose_policy_change", encode_args(("ic-vote", PolicyChange::EvmDeploy { source_path: "token.hex".into(), gas_limit: 3_000_000 }, Vote::Approve, None::<String>)).unwrap(), &["deploy \"token.hex\" as a contract on the EVM chain", "gas limit of 3000000", "the owner's gas balance"]),
            ("propose_policy_change", encode_args(("ic-vote", PolicyChange::SiteRoot { root: "web".into() }, Vote::Approve, None::<String>)).unwrap(), &["Approve a policy change on \"ic-vote\"", "serve the repository's site from \"web\""]),
            ("propose_policy_change", encode_args(("ic-vote", PolicyChange::Transfer { new_owner: p }, Vote::Reject, None::<String>)).unwrap(), &["Reject the policy change", "offer the repository to 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe as its new owner"]),
            ("set_wasm_deploy", encode_args(("ic-vote", "app", "app.wasm")).unwrap(), &["app.wasm", "its app canister"]),
            ("set_deploy_mode", encode_args(("ic-vote", "reinstall")).unwrap(), &["REINSTALL", "WIPE ALL STATE"]),
            ("set_deploy_mode", encode_args(("ic-vote", "upgrade")).unwrap(), &["keeps its state"]),
            ("deploy_now", encode_args(("ic-vote",)).unwrap(), &["now, without a push", "newest approved commit", "NEW contract", "charged to your ic-git balance", "held from your gas balance"]),
            ("set_site", encode_args(("ic-vote", "site")).unwrap(), &["site/", "/site/ic-vote/"]),
            ("set_site", encode_args(("ic-vote", "")).unwrap(), &["repository root"]),
            ("set_site_domains", encode_args(("ic-vote", vec!["Vote.Example.", "www.vote.example"])).unwrap(), &["https://vote.example/, https://www.vote.example/", "as well as at /site/ic-vote/", "boundary nodes", "TXT record at _ic-git.<domain> that reads \"ic-vote\"", "another site here holds moves to this one", "lookups are charged"]),
            ("set_site_domains", encode_args(("ic-vote", Vec::<String>::new())).unwrap(), &["no domain of its own", "only at /site/ic-vote/"]),
            ("set_site_host", encode_args(("ic-vote", true)).unwrap(), &["\"ic-vote\"", "a canister of its own", "1.5 trillion", "owner's ic-git balance"]),
            ("set_site_host", encode_args(("ic-vote", false)).unwrap(), &["\"ic-vote\""]),
            ("evm_registry_publish_site", encode_args(("ic-vote",)).unwrap(), &["provenance record", "EVM action fee", "to your gas balance"]),
        ];
        for (method, arg, expect) in cases {
            let text = text(method, arg).unwrap_or_else(|e| panic!("{method}: {e:?}"));
            for needle in expect {
                assert!(text.contains(needle), "{method}: expected {needle:?} in {text:?}");
            }
        }
        assert!(describe("create_push_token", &encode_args(("r",)).unwrap()).is_none(), "the git side's");
        // A wallet's call carries no cycles, and the ingress filter refuses it:
        // not described, so not signed.
        assert!(describe("deposit", &encode_args(()).unwrap()).is_none());
        assert!(describe("charge_rent_now", &encode_args(()).unwrap()).is_none(), "not for a wallet");
    }

    /// A gas amount is named in the ledger's asset, with the ledger's id.
    #[test]
    fn a_gas_call_names_its_amount_in_the_ledgers_asset() {
        crate::gas::set_ledger(Some(Principal::from_text(crate::gas::CKSEPOLIAETH_LEDGER).unwrap()));
        let dep = text("deposit_gas", encode_args((candid::Nat::from(25_000_000_000_000_000u64),)).unwrap()).unwrap();
        for needle in ["Deposit 0.025 ckSepoliaETH", "apia6-jaaaa-aaaar-qabma-cai", "withdraw what is left"] {
            assert!(dep.contains(needle), "{needle:?} in {dep:?}");
        }
        let out = text("withdraw_gas", encode_args((candid::Nat::from(1_000_000_000_000_000_000u64),)).unwrap()).unwrap();
        assert!(out.contains("Withdraw 1 ckSepoliaETH") && out.contains("fee comes out"), "{out:?}");
        crate::gas::set_ledger(None);
    }

    #[test]
    fn arguments_that_do_not_decode_are_an_error_not_a_guess() {
        // The wrong shape for create_repo: a number where the name goes.
        let err = text("create_repo", encode_args((7u64,)).unwrap()).unwrap_err();
        assert!(matches!(err, Icrc21Error::ConsentMessageUnavailable(ErrorInfo { ref description }) if description.contains("create_repo")));
    }

    #[test]
    fn a_ballot_the_call_would_refuse_is_not_described() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        for reason in [None, Some("  ".to_string()), Some("x".repeat(1025))] {
            let err = text("cast_ballot", encode_args(("ic-vote", commit, Vote::Object, reason)).unwrap()).unwrap_err();
            assert!(matches!(err, Icrc21Error::ConsentMessageUnavailable(ErrorInfo { ref description }) if description.contains("reason")));
        }
        // A reason is trimmed the way the call stores it.
        let text = text("cast_ballot", encode_args(("ic-vote", commit, Vote::Approve, Some(" reviewed \n"))).unwrap()).unwrap();
        assert!(text.ends_with("Reason: reviewed"), "{text:?}");
    }

    #[test]
    fn cycles_read_the_way_the_console_prints_them() {
        assert_eq!(cycles(2_000_000_000_000), "2.000 T cycles");
        assert_eq!(cycles(2_100_000_000_000), "2.100 T cycles");
        assert_eq!(cycles(10_000_000_000), "0.010 T cycles");
        assert_eq!(cycles(1_500_000_000), "1.5 B cycles");
        assert_eq!(cycles(100_000_000), "100 M cycles");
    }
}
