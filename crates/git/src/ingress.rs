//! The git canister's methods as ingress messages
//! (ic_git_common::ingress): who may send each. A method without a line
//! here is refused, and the canister's tests hold the list to its `.did`.

use candid::Principal;
use ic_git_common::ingress::{Rule::{self, *}, CONSENT, PUSH, QUERY_ONLY, READ, TENANT};

/// The authority is a canister: its messages never come signed by a key.
const AUTHORITY: Rule = NotIngress("only the authority may call this");

pub const RULES: &[(&str, Rule)] = &[
    // The authority's messages.
    ("set_deploy_configs", AUTHORITY),
    ("set_push_policy", AUTHORITY),
    ("set_cover", AUTHORITY),
    ("set_approved", AUTHORITY),
    ("set_site", AUTHORITY),
    ("set_site_domains", AUTHORITY),
    ("set_site_host", AUTHORITY),
    ("site_hosts", AUTHORITY),
    ("site_host_cycles", AUTHORITY),
    ("check_new_repo", AUTHORITY),
    ("create_repo", AUTHORITY),
    ("has_commit", AUTHORITY),
    ("reset_history", AUTHORITY),
    ("standings", AUTHORITY),
    ("record_artifact", AUTHORITY),
    ("release_job", AUTHORITY),
    ("reply_chunk", AUTHORITY),
    // A push, through the gateway: taken with a push token only.
    ("http_request_update", PUSH),
    // Operators. A controller is one, so the record a controller alone
    // publishes is here; so is the export, which the importer, a
    // canister, reads besides them.
    ("registry_publish_canister", Operator),
    ("restream_objects", Operator),
    ("unformed_trees", Operator),
    ("sweep_objects", Operator),
    ("freeze", Operator),
    ("unfreeze", Operator),
    ("set_importer", Operator),
    ("export_page", Operator),
    ("digest_step", Operator),
    ("import_start", Operator),
    ("import_reset", Operator),
    ("authorize", Operator),
    ("deauthorize", Operator),
    ("dead_push_tokens", Operator),
    ("purge_dead_push_token", Operator),
    // A repo's writers, and taken from no one else (`standing`).
    ("create_push_token", TENANT),
    ("revoke_push_token", TENANT),
    ("revoke_push_token_id", TENANT),
    // Pull requests: a writer's too, and a request's author closes it.
    ("open_pull", TENANT),
    ("close_pull", TENANT),
    // What a wallet asks before it signs.
    ("icrc21_canister_call_consent_message", CONSENT),
    // The queries answered as queries alone: lists, histories, scans and
    // HTTP, whose work grows with what the canister holds.
    ("http_request", QUERY_ONLY),
    ("http_request_streaming_callback", QUERY_ONLY),
    ("get_object", QUERY_ONLY),
    ("list_push_tokens", QUERY_ONLY),
    ("list_pulls", QUERY_ONLY),
    ("list_refs", QUERY_ONLY),
    ("list_repos", QUERY_ONLY),
    // The queries of one record, which anyone may send as an update.
    ("get_authority", READ),
    ("cycle_balance", READ),
    ("sites_to_certify", READ),
    ("frozen", READ),
    ("get_importer", READ),
    ("get_digest", READ),
    ("import_status", READ),
    ("list_authorized", READ),
    ("get_pull", READ),
    ("get_site", READ),
    ("get_domain_site", READ),
    ("get_site_host", READ),
    ("site_host_module", READ),
    ("icrc10_supported_standards", READ),
];

pub fn rule(method: &str) -> Option<Rule> {
    ic_git_common::ingress::find(RULES, method)
}

/// Could this call be for `who`, who is signed in and no operator? Asked
/// of the `TENANT` methods once the message is otherwise taken (the kit's
/// `Filter::signed_in`). Each is a writer's on one repo -- the one it
/// names, or the one its token is for -- and the answer is the method's
/// own (`mirror::may_write`).
pub fn signed_in(method: &str, who: &Principal, arg: &[u8]) -> Result<(), String> {
    let named = ic_git_common::ingress::first_text(arg).ok_or_else(|| format!("{method}: the argument is not this call's"))?;
    let repo = match method {
        "create_push_token" => named,
        "revoke_push_token" => crate::tokens::repo_of(&named).ok_or("revoke_push_token: no such push token")?,
        "revoke_push_token_id" => crate::tokens::find_id(&named)?.1,
        "open_pull" => named,
        "close_pull" => {
            // Its author closes a request whatever they may write now.
            let id = candid::decode_args::<(String, u64)>(arg).map_err(|_| "close_pull: the argument is not this call's")?.1;
            if crate::pulls::is_author_of_open(&named, id, who) {
                return Ok(());
            }
            named
        }
        // A tenant's method with no answer here is taken from no one: the
        // tests hold every one to a line above.
        _ => return Err(format!("{method}: no one has standing for this call")),
    };
    crate::mirror::may_write(&repo, who, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use candid::encode_args;
    use ic_git_common::ingress::{take, Filter};

    /// This side's filter, with no operators: the canister's own adds
    /// them and the push's reading.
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
    }

    /// Every tenant method has its answer, and it is no to a stranger.
    #[test]
    fn a_stranger_has_standing_for_nothing() {
        let stranger = Principal::from_slice(&[211; 8]);
        for (method, _) in RULES.iter().filter(|(_, r)| *r == TENANT) {
            let e = take(&Side, method, &stranger, &encode_args(("no-such",)).unwrap()).unwrap_err();
            assert!(!e.contains("no one has standing"), "{method} has no answer: {e}");
            assert!(take(&Side, method, &stranger, b"junk").is_err(), "{method}");
        }
        assert_eq!(take(&Side, "get_site", &stranger, b""), Ok(()));
    }

    /// A read of more than one record is no update of a stranger's, the
    /// anonymous principal's least of all: the canister would pay for
    /// running it on every replica.
    #[test]
    fn a_heavy_read_is_not_taken_as_an_update() {
        for who in [Principal::from_slice(&[211; 8]), Principal::anonymous()] {
            for method in ["http_request", "http_request_streaming_callback", "get_object", "list_refs", "list_repos", "list_pulls", "list_push_tokens"] {
                let e = take(&Side, method, &who, b"").unwrap_err();
                assert!(e.contains("is not an operator"), "{method}: {e}");
            }
        }
    }
}
