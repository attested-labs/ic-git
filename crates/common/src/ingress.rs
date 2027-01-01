//! The ingress filter (`canister_inspect_message`), which decides which
//! signed messages a canister takes in at all, as ic-git runs it: the
//! kit's (ic_dev_kit_rs::ingress), with ic-git's bounds and its names for
//! the rules its sides list.
//!
//! A canister pays for every ingress message it accepts, by its bytes,
//! whether or not the call then does anything: a call its guard refuses,
//! or one whose argument does not decode, costs it the same as one that
//! runs. Without a filter anyone can send any method a 2 MiB argument, as
//! often as the subnet lets them, and the canister pays for each. The
//! filter runs before that charge, on one replica, and costs the canister
//! nothing; what it refuses is never charged.
//!
//! It refuses only what the call would refuse anyway, or could do nothing
//! with: a method only another canister calls, an operator's method from
//! anyone else, the anonymous principal where a call needs a caller, and
//! an argument larger than any real one. One bound is the filter's own:
//! the size of a tenant's argument (`MAX_ARG`), which no call here comes
//! near.
//!
//! A tenant's call is taken only from a caller it could be for: each side
//! asks its own state (its `signed_in`, and the authority's `member`, the
//! kit's `Filter` answers) whether the caller has a part in
//! the repo the call names, an account that covers the repo it would
//! create, a deposit to finish. A stranger is left the calls that are
//! anyone's, and those are small: a first deposit (a number), a query
//! of one record sent as an update (`MAX_READ_ARG`), a consent message
//! (`MAX_CONSENT_ARG`). A query that reads more than one record is taken
//! as an update from operators alone (`QUERY_ONLY`).
//!
//! It is not an access check. A call from another canister never passes
//! through it, and a replica that skips it is not caught: every guard and
//! every check a method makes stays where it is. What is left after it is
//! the price of a message that is taken, which no filter removes: its
//! fixed part, and its bytes up to those bounds.
//!
//! Each side lists its methods' rules (its `ingress.rs`); a method with no
//! rule is refused, and each canister's tests hold its list to its `.did`.
//! Each canister runs the filter as the kit's `Filter`, with its own
//! operators and, for a push, its own reading (`Inspect`).

pub use ic_dev_kit_rs::ingress::*;

/// The most an argument may weigh from a caller who is not an operator,
/// in bytes. The largest a tenant sends is a list of eight domain names
/// or an SSH public key, a few kilobytes.
pub const MAX_ARG: usize = 16 << 10;

/// The most a query's argument may weigh when it is sent as an update:
/// a repo's name, a principal, a commit, a small request.
pub const MAX_READ_ARG: usize = 1 << 10;

/// The same for the consent message, which anyone may ask for and whose
/// argument carries another call's inside it: the largest one described
/// is a list of eight domain names, under three kilobytes.
pub const MAX_CONSENT_ARG: usize = 8 << 10;

/// The same for a deposit from a ledger, whose argument is one number
/// and which a caller with no account yet must be able to send.
pub const MAX_DEPOSIT_ARG: usize = 64;

/// A tenant's call, which the side then answers for by the method (its
/// `signed_in`).
pub const TENANT: Rule = Rule::SignedIn(MAX_ARG);

/// A tenant's call on the repo its first argument names, taken from its
/// owner, a member, or the one it is offered to (the authority's
/// `member`).
pub const MEMBER: Rule = Rule::Member(MAX_ARG);

/// A query, which anyone may send as an update for a certified answer.
/// For a read of one record only: the canister pays for running an update,
/// so a read whose work grows with what the canister holds is a
/// `QUERY_ONLY`.
pub const READ: Rule = Rule::Query(MAX_READ_ARG);

/// A query that is answered as a query and no other way: a list, a
/// history, a scan, an HTTP request, whose work grows with what the
/// canister holds. Sent as an update it would run on every replica at the
/// canister's cost, for anyone, as often as the subnet took it (until
/// 2026-12 it did: an anonymous `http_request` of a hundred bytes built a
/// repo's whole pack). The filter takes it as an update from operators
/// alone, and the method's guard (`query_only`) refuses it from a
/// canister, which no filter sees.
pub const QUERY_ONLY: Rule = Rule::Operator;

/// The guard of a `QUERY_ONLY` method: refused when it runs as an update
/// (replicated), unless an operator sent it. As a query it runs on one
/// replica and costs its caller's patience only.
pub fn query_only(operator: impl FnOnce() -> bool) -> Result<(), String> {
    if ic_cdk::api::in_replicated_execution() && !operator() {
        Err("this is a query: send it as one".to_string())
    } else {
        Ok(())
    }
}

/// What is wrong between a canister's source and its rules, for its
/// tests: a query under `QUERY_ONLY` (or an operator's) with no guard,
/// which a canister's call or a replica that skipped the filter would run
/// as an update; and a `READ` with one, which the other canister reads as
/// a message. Empty when they agree. `src` is the text of the file that
/// declares the canister's methods.
pub fn unguarded(src: &str, rule: impl Fn(&str) -> Option<Rule>) -> Vec<String> {
    const ATTR: &str = concat!("#[ic_cdk", "::query");
    let mut wrong = Vec::new();
    for (at, _) in src.match_indices(ATTR) {
        let rest = &src[at..];
        let Some(end) = rest.find(']') else { continue };
        let guarded = rest[..end].contains("guard = \"");
        let Some(name) = rest[end..].split_once("fn ").and_then(|(_, after)| after.split('(').next()) else { continue };
        match rule(name) {
            Some(Rule::Query(_)) if guarded => wrong.push(format!("{name} is a READ, with a guard")),
            Some(Rule::Operator) if !guarded => wrong.push(format!("{name} is a query no guard keeps from running as an update")),
            _ => {}
        }
    }
    wrong
}

/// What a wallet asks before it signs (ICRC-21), from anyone.
pub const CONSENT: Rule = Rule::Open(MAX_CONSENT_ARG);

/// `http_request_update`, from anyone and of any size as far as the list
/// goes: the canister reads the request itself, and takes it only with a
/// push token, for a push its payer covers (`http_request_less_body`).
pub const PUSH: Rule = Rule::Inspect;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_held_to_its_rule_by_its_guard() {
        let rule = |m: &str| match m {
            "one" | "one_guarded" => Some(READ),
            "many" | "many_bare" | "admin" => Some(QUERY_ONLY),
            _ => None,
        };
        let attr = concat!("#[ic_cdk", "::query");
        let src = format!(
            "{attr}]\nfn one() {{}}\n{attr}(guard = \"query_only\")]\nfn many(a: u8) {{}}\n{attr}(guard = \"is_admin\")]\nasync fn admin() {{}}\n\
             {attr}]\nfn many_bare() {{}}\n{attr}(guard = \"query_only\")]\nfn one_guarded() {{}}\n#[ic_cdk::update]\nfn write() {{}}\n"
        );
        assert_eq!(
            unguarded(&src, rule),
            ["many_bare is a query no guard keeps from running as an update", "one_guarded is a READ, with a guard"]
        );
    }
}
