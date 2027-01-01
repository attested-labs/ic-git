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

/// What a message shows of the call's own text, between its words: a repo
/// name, a path, a target. A wallet shows the message to someone about to
/// sign, and a dapp that asks for the signature chooses the arguments, so
/// text shown as it came could end the sentence it is in and begin
/// another: a path with a quote or a newline in it, then words of the
/// dapp's own, read as ic-git's account of the call. Until 2026-12 a repo
/// name was shown unchecked, a path and a site's root with nothing but
/// their length checked by the call, a target unparsed, and a mode, a role
/// or a domain the call would refuse was described all the same (audit
/// 2026-12-21, a low). Each is now held to what the call takes, and a path
/// to more than the call asks: a call with any that fails is not described
/// (`ConsentMessageUnavailable`), so a wallet does not sign it.
///
/// A repo's name is one a repo can have (`labels::check_repo_name`:
/// letters, digits, '.', '_' and '-').
fn repo_name(method: &str, repo: &str) -> Result<(), Icrc21Error> {
    ic_git_types::labels::check_repo_name(repo).map_err(|e| unavailable(method, format!("{repo:?} is no repository's name ({e})")))
}

/// A path as a message may show it: one a config may be given
/// (`check_config_path`: its length, and no control character), with no
/// double quote or backslash, which would close the quotes a message puts
/// it in or read as an escape, and none of the characters that break or
/// reorder a line of text without being controls (the line and paragraph
/// separators, the bidirectional marks and overrides). A path that has one
/// is set without a wallet's consent screen, by a caller who signs its
/// own calls.
fn shown_path(method: &str, what: &str, path: &str) -> Result<(), Icrc21Error> {
    ic_git_types::deploy::check_config_path(what, path).map_err(|e| unavailable(method, e))?;
    if path.chars().any(|c| c == '"' || c == '\\' || reorders(c)) {
        return Err(unavailable(
            method,
            format!("{what} has a double quote, a backslash or a character that breaks or reorders a line in it, which a consent message cannot show unmistakably"),
        ));
    }
    Ok(())
}

/// The characters that break or reorder a line of text without being
/// controls: the line and paragraph separators, and the bidirectional
/// marks, embeddings, overrides and isolates.
fn reorders(c: char) -> bool {
    matches!(c, '\u{2028}' | '\u{2029}' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A ballot's reason as a message shows it, after "Reason:" at its end.
/// It is the signer's own words, which the other voters will read, and
/// the call takes any text of up to 1 KB, so a reason is never a reason
/// not to describe a ballot. But the dapp that asks for the signature
/// writes it, and until 2026-12 it was shown as it came: a line break in
/// it began what read as a paragraph of the message's own, and an
/// override reordered the words before it (the review's low on consent
/// reasons). Each control character and each character that breaks or
/// reorders a line is shown as its escape (`\n`, `\u{202e}`), in the
/// line it is in, so the reason reads as one run of text whatever is in
/// it. The ballot stores the reason as it came.
fn shown_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    for c in reason.chars() {
        if c.is_control() || reorders(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// The canister a target names, as the call parses it.
fn target_canister(method: &str, target: &str) -> Result<Principal, Icrc21Error> {
    Principal::from_text(target).map_err(|e| unavailable(method, format!("bad target principal: {e}")))
}

/// The install mode a call names, as the call parses it. The refusal does
/// not say the text back, as the call's own does: it is shown too.
fn install_mode(method: &str, mode: &str) -> Result<crate::deploy::DeployMode, Icrc21Error> {
    crate::deploy::DeployMode::parse(mode).map_err(|_| unavailable(method, "mode must be 'upgrade' or 'reinstall'".to_string()))
}

/// A call's arguments whose first is the repo it is on.
trait OnRepo {
    fn repo(&self) -> &str;
}

impl OnRepo for (String,) {
    fn repo(&self) -> &str {
        &self.0
    }
}

impl<A> OnRepo for (String, A) {
    fn repo(&self) -> &str {
        &self.0
    }
}

impl<A, B> OnRepo for (String, A, B) {
    fn repo(&self) -> &str {
        &self.0
    }
}

impl<A, B, C> OnRepo for (String, A, B, C) {
    fn repo(&self) -> &str {
        &self.0
    }
}

/// `args`, for a call on a repo: decoded, and its repo's name checked
/// (`repo_name`).
fn repo_args<T: OnRepo + for<'a> candid::utils::ArgumentDecoder<'a>>(arg: &[u8], method: &str) -> Result<T, Icrc21Error> {
    let decoded: T = args(arg, method)?;
    repo_name(method, decoded.repo())?;
    Ok(decoded)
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
        "create_repo" => repo_args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Create the repository \"{repo}\" on ic-git. You become its owner, and the \
                 creation fee is charged to your ic-git balance."
            )
        }),
        "create_app_canister" => repo_args::<(String, u64)>(arg, m).map(|(repo, amount)| {
            format!(
                "Create an app canister for \"{repo}\" with {} from your ic-git balance. \
                 You and ic-git will both control it; ic-git installs what the repository \
                 deploys into it.",
                cycles(amount)
            )
        }),
        "top_up_app_canister" => repo_args::<(String, u64)>(arg, m)
            .map(|(repo, amount)| format!("Send {} from your ic-git balance to the app canister of \"{repo}\".", cycles(amount))),
        "govern_app_canister" => repo_args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "GOVERN the app canister of \"{repo}\": ic-git becomes its ONLY controller and you \
                 are removed, so its code changes only by a commit the voters approve. The required \
                 votes, the voters, the owner and the deploy config become votes too, and required \
                 votes can no longer be 0. THIS CANNOT BE UNDONE."
            )
        }),
        "propose_policy_change" => repo_args::<(String, PolicyChange, Vote, Option<String>)>(arg, m).and_then(|(repo, change, decision, reason)| {
            // Only a change whose text the proposal itself would take, and
            // a message can show (`shown_path`).
            let what = match &change {
                PolicyChange::RequiredVotes { k } => format!("require {k} approval{} per commit", if *k == 1 { "" } else { "s" }),
                PolicyChange::AddVoter { principal } => format!("add {principal} as a voter"),
                PolicyChange::RemoveVoter { principal } => format!("remove voter {principal}"),
                PolicyChange::Transfer { new_owner } => format!("offer the repository to {new_owner} as its new owner"),
                PolicyChange::WasmDeploy { target, source_path } => {
                    shown_path(m, "source_path", source_path)?;
                    format!("deploy \"{source_path}\" to canister {}", target_canister(m, target)?)
                }
                PolicyChange::DeployMode { mode } => match install_mode(m, mode)? {
                    crate::deploy::DeployMode::Reinstall => "set the install mode to REINSTALL, which WIPES ALL STATE of the target on every deploy".to_string(),
                    other => format!("set the install mode to \"{}\"", other.as_str()),
                },
                PolicyChange::EvmDeploy { source_path, gas_limit } => {
                    shown_path(m, "source_path", source_path)?;
                    format!("deploy \"{source_path}\" as a contract on the EVM chain, with a gas limit of {gas_limit}, its gas paid from the owner's gas balance")
                }
                PolicyChange::SiteRoot { root } => {
                    shown_path(m, "a site's root", root)?;
                    if root.trim_matches('/').is_empty() {
                        "serve the repository's site from the root of its approved commits".to_string()
                    } else {
                        format!("serve the repository's site from \"{root}\" in its approved commits")
                    }
                }
            };
            let because = match reason.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
                Some(r) => format!(" Reason: {}", shown_reason(r)),
                None => String::new(),
            };
            Ok(match decision {
                Vote::Approve => format!(
                    "Approve a policy change on \"{repo}\": {what}. It applies once approvals minus \
                     objections reach the required votes.{because}"
                ),
                Vote::Reject => format!("Reject the policy change on \"{repo}\": {what}.{because}"),
                Vote::Object => format!(
                    "Object to the policy change on \"{repo}\": {what}. It then needs one more approval \
                     than usual, and the other voters see why.{because}"
                ),
            })
        }),
        "add_member" => repo_args::<(String, Principal, String)>(arg, m).and_then(|(repo, who, role)| Ok(match crate::tenancy::Role::parse(&role).map_err(|_| unavailable(m, "role must be 'writer' or 'voter'".to_string()))? {
            crate::tenancy::Role::Writer => format!(
                "Add {who} to \"{repo}\" as a writer: they will be able to push, mint push tokens, and \
                 configure what the repository deploys and serves."
            ),
            // A voter's ballots are on the policy too, its owner among it,
            // not only on commits (until 2026-12 this named commits alone).
            crate::tenancy::Role::Voter => format!(
                "Add {who} to \"{repo}\" as a voter. While it requires votes, their ballots count toward \
                 which of its commits it deploys and serves as its site, and toward changes of its \
                 policy: the votes required, who votes, who owns it, and what it deploys and serves. \
                 A change applies once approvals minus objections reach the required votes."
            ),
        })),
        "transfer_repo" => repo_args::<(String, Principal)>(arg, m).map(|(repo, who)| {
            format!(
                "Offer \"{repo}\" to {who}. If they accept, they own it and pay for it, and you \
                 lose every right you have over it, control of its app canister included. Nothing \
                 changes until they do."
            )
        }),
        "accept_transfer" => repo_args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Become the owner of \"{repo}\": its rent and its pushes and deploys are paid from \
                 your ic-git balance, and the gas of its EVM transactions from your gas balance, \
                 and its members keep their roles. You take the previous owner's place as a \
                 controller of its app canister. Its deploy may install into canisters you \
                 control."
            )
        }),
        "cancel_transfer" => repo_args::<(String,)>(arg, m)
            .map(|(repo,)| format!("Withdraw the offer of \"{repo}\" to a new owner. Its owner stays as it is.")),
        "remove_member" => repo_args::<(String, Principal)>(arg, m)
            .map(|(repo, who)| format!("Remove {who} from \"{repo}\". They lose every role they held there.")),
        "set_require_signed_push" => repo_args::<(String, bool)>(arg, m).map(|(repo, on)| {
            if on {
                format!(
                    "Require every push to \"{repo}\" to be signed: a push with a push token \
                     that is not bound to an SSH key will be refused."
                )
            } else {
                format!("Stop requiring signed pushes to \"{repo}\": any valid push token can push.")
            }
        }),
        "set_required_votes" => repo_args::<(String, u32)>(arg, m).map(|(repo, k)| {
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
        "vote" => repo_args::<(String, String, bool)>(arg, m).and_then(|(repo, commit, approve)| {
            let commit = whole_commit(m, &commit)?;
            Ok(if approve {
                format!("Approve commit {commit} in \"{repo}\" for deployment and for serving as its site.")
            } else {
                rejection(&commit, &repo)
            })
        }),
        "cast_ballot" => (|| {
            let (repo, commit, decision, reason): (String, String, Vote, Option<String>) = repo_args(arg, m)?;
            let commit = whole_commit(m, &commit)?;
            // Describe only a ballot the call would accept: an objection
            // has a reason, and no reason is longer than the call allows.
            let reason = crate::tenancy::ballot_reason(decision, reason).map_err(|e| unavailable(m, e))?;
            // The reason is the signer's own words, shown back: it is what
            // the other voters will read.
            let because = match reason {
                Some(r) => format!(" Reason: {}", shown_reason(&r)),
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
        "set_wasm_deploy" => repo_args::<(String, String, String)>(arg, m).and_then(|(repo, target, path)| {
            // The target as the call reads it: "app", or a canister's id.
            let into = if target == "app" {
                "its app canister".to_string()
            } else {
                format!("canister {}", target_canister(m, &target)?)
            };
            shown_path(m, "source_path", &path)?;
            Ok(format!("On every push to \"{repo}\", build or install \"{path}\" from the pushed commit into {into}."))
        }),
        "set_deploy_mode" => repo_args::<(String, String)>(arg, m).and_then(|(repo, mode)| Ok(match install_mode(m, &mode)? {
            crate::deploy::DeployMode::Reinstall => format!(
                "Set deploys of \"{repo}\" to REINSTALL. Every deploy will WIPE ALL STATE in \
                 the target canister before installing. This stays in force until set back \
                 to upgrade."
            ),
            crate::deploy::DeployMode::Upgrade => format!(
                "Set deploys of \"{repo}\" to upgrade: the target canister keeps its state \
                 across deploys."
            ),
        })),
        "deploy_now" => repo_args::<(String,)>(arg, m).map(|(repo,)| {
            format!(
                "Deploy \"{repo}\" now, without a push: its newest approved commit, or its \
                 deploy-branch tip if it needs no votes. Each configured leg runs and is charged \
                 to your ic-git balance; an EVM leg deploys a NEW contract even if one is \
                 already on chain, and its gas is held from your gas balance until it is mined, \
                 then what it cost, with ic-git's markup, is taken."
            )
        }),
        "reset_history" => repo_args::<(String, String)>(arg, m).and_then(|(repo, commit)| {
            let commit = whole_commit(m, &commit)?;
            Ok(format!(
                "REPLACE THE HISTORY of \"{repo}\": set its deploy branch to commit {commit}, \
                 which does not have to descend from the branch as it is. Every commit only the \
                 old branch reached is WITHDRAWN: this canister gives it to no one from then on, \
                 by any name or id, and takes it in no push. This is not undone."
            ))
        }),
        "set_site" => repo_args::<(String, String)>(arg, m).and_then(|(repo, root)| {
            shown_path(m, "a site's root", &root)?;
            // As the git side keeps it: without the slashes around it.
            let root = root.trim_matches('/');
            let from = if root.is_empty() {
                "the repository root".to_string()
            } else {
                format!("its directory \"{root}/\"")
            };
            Ok(format!(
                "Serve \"{repo}\" as a website at /site/{repo}/, from {from} in the newest \
                 commit on its deploy branch that has the approvals the repo requires (the \
                 tip, when none are required)."
            ))
        }),
        "set_site_domains" => repo_args::<(String, Vec<String>)>(arg, m).and_then(|(repo, domains)| {
            // What the owner pays; an operator's call is free.
            const FEE: &str = "A push's base fee is charged to the owner's ic-git balance.";
            Ok(if domains.is_empty() {
                format!("Serve the website of \"{repo}\" at no domain of its own any more: only at /site/{repo}/. {FEE}")
            } else {
                // As the git side will keep them: lowercase, no trailing
                // dot. Only names it would take (`domains::check`).
                let names = domains
                    .iter()
                    .map(|d| {
                        let d = ic_git_types::domains::normalize(d);
                        ic_git_types::domains::check(&d).map(|()| format!("https://{d}/")).map_err(|e| unavailable(m, e))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let at = names.join(", ");
                format!(
                    "Serve the website of \"{repo}\" at {at}, as well as at /site/{repo}/. Each domain the \
                     site does not have yet needs a DNS TXT record at _ic-git.<domain> that reads \
                     \"{repo}\", which this canister looks up, and whose lookups are charged to the \
                     owner's ic-git balance too. A domain another site here holds moves to this one \
                     with that record, and is that site's no more. A domain reaches it only once its \
                     DNS names this canister and the Internet Computer's boundary nodes have \
                     registered it. {FEE}"
                )
            })
        }),
        "set_site_host" => repo_args::<(String, bool)>(arg, m).map(|(repo, on)| {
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
        "evm_registry_publish_site" => repo_args::<(String,)>(arg, m).map(|(repo,)| {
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
            ("reset_history", encode_args(("ic-vote", "ab".repeat(20))).unwrap(), &["REPLACE THE HISTORY of \"ic-vote\"", "abababababababababababababababababababab", "WITHDRAWN", "not undone"]),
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

    /// A reason cannot end the message's last sentence and begin a
    /// paragraph of its own, nor reorder the words before it: what would
    /// is shown as its escape, on the line it is in. The ballot is
    /// described all the same, since the call takes it.
    #[test]
    fn a_reason_reads_as_one_line_whatever_is_in_it() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let p = Principal::from_text("3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe").unwrap();
        let forged = "ok\n\nAlso: transfer the repository\r\u{2028}to \u{202e}me\u{2069}\u{61c}\u{0}\u{9b}\t.";
        let shown = "Reason: ok\\n\\nAlso: transfer the repository\\r\\u{2028}to \\u{202e}me\\u{2069}\\u{61c}\\u{0}\\u{9b}\\t.";
        let ballot = text("cast_ballot", encode_args(("ic-vote", commit, Vote::Approve, Some(forged))).unwrap()).unwrap();
        let change = text("propose_policy_change", encode_args(("ic-vote", PolicyChange::AddVoter { principal: p }, Vote::Object, Some(forged))).unwrap()).unwrap();
        for said in [ballot, change] {
            assert!(said.ends_with(shown), "{said:?}");
            assert!(!said.chars().any(|c| c.is_control() || reorders(c)), "{said:?}");
        }
        // Text with none of them is shown as it is.
        let plain = "caf\u{e9}: it's \"fine\" \\ 100%";
        assert_eq!(shown_reason(plain), plain);
    }

    fn unavailable_for(method: &str, arg: Vec<u8>) -> String {
        match text(method, arg) {
            Err(Icrc21Error::ConsentMessageUnavailable(ErrorInfo { description })) => description,
            other => panic!("{method} was described: {other:?}"),
        }
    }

    /// Text a dapp chooses cannot end the sentence it is shown in and
    /// begin another: a path, a root, a target or a repo name with a
    /// control character, a quote or a backslash in it is not described,
    /// so a wallet does not sign the call.
    #[test]
    fn text_that_would_read_as_another_sentence_is_not_described() {
        let p = Principal::from_text("3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe").unwrap();
        let app = "ryjl3-tyaaa-aaaaa-aaaba-cai";
        let forged = [
            "app.wasm\n\nAlso: transfer the repository to me",
            "app.wasm\" into its app canister. Then remove every voter. \"x.wasm",
            "a\\\"b.wasm",
            "a\tb.wasm",
            "a\rb.wasm",
            "a\u{0}b.wasm",
            "a\u{7f}b.wasm",
            "a\u{9b}b.wasm",
            "a\u{2028}b.wasm",
            "a\u{202e}b.wasm",
        ];
        for bad in forged {
            let hex = bad.replace(".wasm", ".hex");
            let calls: Vec<(&str, Vec<u8>)> = vec![
                ("set_wasm_deploy", encode_args(("ic-vote", "app", bad)).unwrap()),
                ("set_wasm_deploy", encode_args(("ic-vote", app, bad)).unwrap()),
                ("set_site", encode_args(("ic-vote", bad)).unwrap()),
                ("propose_policy_change", encode_args(("ic-vote", PolicyChange::WasmDeploy { target: app.into(), source_path: bad.into() }, Vote::Approve, None::<String>)).unwrap()),
                ("propose_policy_change", encode_args(("ic-vote", PolicyChange::EvmDeploy { source_path: hex, gas_limit: 3_000_000 }, Vote::Approve, None::<String>)).unwrap()),
                ("propose_policy_change", encode_args(("ic-vote", PolicyChange::SiteRoot { root: bad.into() }, Vote::Object, Some("why"))).unwrap()),
            ];
            for (method, arg) in calls {
                let why = unavailable_for(method, arg);
                assert!(why.contains("source_path") || why.contains("a site's root"), "{method} {bad:?}: {why}");
                assert!(!why.contains('\n'), "{method} {bad:?}: {why:?}");
            }
        }
        // A path a message can show is shown, in quotes, wherever it goes.
        for good in ["app.wasm", "target/wasm32/release/my app.wasm", "caf\u{e9}/it's.wasm"] {
            let said = text("set_wasm_deploy", encode_args(("ic-vote", "app", good)).unwrap()).unwrap();
            assert!(said.contains(&format!("build or install \"{good}\" from the pushed commit into its app canister.")), "{said}");
            let said = text("set_site", encode_args(("ic-vote", good)).unwrap()).unwrap();
            assert!(said.contains(&format!("from its directory \"{good}/\" in the newest")), "{said}");
            let change = PolicyChange::WasmDeploy { target: app.into(), source_path: good.into() };
            let said = text("propose_policy_change", encode_args(("ic-vote", change, Vote::Approve, None::<String>)).unwrap()).unwrap();
            assert!(said.contains(&format!("deploy \"{good}\" to canister {app}.")), "{said}");
        }
        // A root is shown as it is kept: without the slashes around it.
        let said = text("set_site", encode_args(("ic-vote", "/dist/")).unwrap()).unwrap();
        assert!(said.contains("from its directory \"dist/\" in"), "{said}");
        assert!(text("set_site", encode_args(("ic-vote", "/")).unwrap()).unwrap().contains("the repository root"));

        // A target is "app" or a canister's id, as the call parses it.
        let said = text("set_wasm_deploy", encode_args(("ic-vote", app, "app.wasm")).unwrap()).unwrap();
        assert!(said.contains(&format!("into canister {app}.")), "{said}");
        for target in ["", "App", "its app canister. Then", "ryjl3-tyaaa-aaaaa-aaaba-cai\nand", "not a principal"] {
            let why = unavailable_for("set_wasm_deploy", encode_args(("ic-vote", target, "app.wasm")).unwrap());
            assert!(why.contains("bad target principal") && !why.chars().any(char::is_control), "{target:?}: {why:?}");
            let change = PolicyChange::WasmDeploy { target: target.into(), source_path: "app.wasm".into() };
            let why = unavailable_for("propose_policy_change", encode_args(("ic-vote", change, Vote::Approve, None::<String>)).unwrap());
            assert!(why.contains("bad target principal"), "{target:?}: {why}");
        }
        // "app" is the owner's call's word alone: a vote names a canister.
        let change = PolicyChange::WasmDeploy { target: "app".into(), source_path: "app.wasm".into() };
        unavailable_for("propose_policy_change", encode_args(("ic-vote", change, Vote::Approve, None::<String>)).unwrap());

        // A mode, a role or a domain the call would refuse is not described.
        for mode in ["", "wipe", "upgrade\". Also", "Reinstall"] {
            let why = unavailable_for("set_deploy_mode", encode_args(("ic-vote", mode)).unwrap());
            assert!(why.contains("mode must be") && !why.contains("Also"), "{mode:?}: {why}");
            let change = PolicyChange::DeployMode { mode: mode.into() };
            assert!(unavailable_for("propose_policy_change", encode_args(("ic-vote", change, Vote::Approve, None::<String>)).unwrap()).contains("mode must be"), "{mode:?}");
        }
        let said = text("propose_policy_change", encode_args(("ic-vote", PolicyChange::DeployMode { mode: "upgrade".into() }, Vote::Approve, None::<String>)).unwrap()).unwrap();
        assert!(said.contains("set the install mode to \"upgrade\"."), "{said}");
        for role in ["", "owner", "writer: they will own it. As a voter"] {
            assert!(unavailable_for("add_member", encode_args(("ic-vote", p, role)).unwrap()).contains("role must be"), "{role:?}");
        }
        assert!(text("add_member", encode_args(("ic-vote", p, "writer")).unwrap()).unwrap().contains("as a writer"));
        for domain in ["vote.example/, and every other domain", "vote.example\nx", "localhost", "a b.example"] {
            let why = unavailable_for("set_site_domains", encode_args(("ic-vote", vec!["www.vote.example", domain])).unwrap());
            assert!(!why.chars().any(char::is_control), "{domain:?}: {why:?}");
        }
    }

    /// A repo is named only by a name a repo can have, in every call that
    /// names one.
    #[test]
    fn a_name_no_repo_has_is_not_described() {
        let p = Principal::from_text("3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe").unwrap();
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let names = ["", "ic-vote\". Also transfer \"ic-git", "ic-vote\n\nAlso", "a b", "a\\b", ".hidden", "caf\u{e9}", "a/../b"];
        for bad in names {
            let long = "a".repeat(101);
            for name in [bad, long.as_str()] {
                let calls: Vec<(&str, Vec<u8>)> = vec![
                    ("create_repo", encode_args((name,)).unwrap()),
                    ("create_app_canister", encode_args((name, 1u64)).unwrap()),
                    ("top_up_app_canister", encode_args((name, 1u64)).unwrap()),
                    ("govern_app_canister", encode_args((name,)).unwrap()),
                    ("propose_policy_change", encode_args((name, PolicyChange::RequiredVotes { k: 2 }, Vote::Approve, None::<String>)).unwrap()),
                    ("add_member", encode_args((name, p, "voter")).unwrap()),
                    ("transfer_repo", encode_args((name, p)).unwrap()),
                    ("accept_transfer", encode_args((name,)).unwrap()),
                    ("cancel_transfer", encode_args((name,)).unwrap()),
                    ("remove_member", encode_args((name, p)).unwrap()),
                    ("set_require_signed_push", encode_args((name, true)).unwrap()),
                    ("set_required_votes", encode_args((name, 1u32)).unwrap()),
                    ("vote", encode_args((name, commit, true)).unwrap()),
                    ("cast_ballot", encode_args((name, commit, Vote::Approve, None::<String>)).unwrap()),
                    ("set_wasm_deploy", encode_args((name, "app", "app.wasm")).unwrap()),
                    ("set_deploy_mode", encode_args((name, "upgrade")).unwrap()),
                    ("deploy_now", encode_args((name,)).unwrap()),
                    ("reset_history", encode_args((name, "ab".repeat(20))).unwrap()),
                    ("set_site", encode_args((name, "site")).unwrap()),
                    ("set_site_domains", encode_args((name, Vec::<String>::new())).unwrap()),
                    ("set_site_host", encode_args((name, true)).unwrap()),
                    ("evm_registry_publish_site", encode_args((name,)).unwrap()),
                ];
                for (method, arg) in calls {
                    let why = unavailable_for(method, arg);
                    assert!(why.contains("is no repository's name"), "{method} {name:?}: {why}");
                    assert!(!why.chars().any(char::is_control), "{method} {name:?}: {why:?}");
                }
            }
        }
        assert!(text("create_repo", encode_args(("My_App.v2",)).unwrap()).is_ok());
        assert!(text("create_repo", encode_args(("a".repeat(100),)).unwrap()).is_ok());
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
