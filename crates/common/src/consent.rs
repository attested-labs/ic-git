//! ICRC-21 consent messages and the ICRC-10 standards list as ic-git
//! answers them: the kit's (ic_dev_kit_rs::icrc21), under ic-git's name.
//!
//! A wallet that signs on a user's behalf (OISY, through ICRC-49) asks the
//! target canister, before signing, for a sentence a person can read: what
//! this call does, with the actual arguments decoded. Without it the wallet
//! refuses to sign at all, which is the right default -- a signature over
//! bytes the signer cannot read is blind signing -- and it is why no console
//! write reached ic-git before this existed.
//!
//! Each side describes its own methods (`ic_git_authority::consent`,
//! `ic_git_git::consent`), and each canister answers with its own side's.
//! The list is closed. A method with no description gets
//! `UnsupportedCanisterCall`, so the wallet refuses it rather than showing a
//! vague message; adding a method to the console means adding it to a
//! side's list. The text describes what the call does to the caller's
//! balance and repos, since that is what the person is consenting to.

pub use ic_dev_kit_rs::icrc21::*;

/// The consent text for the request, from the sides' descriptions in
/// turn; a method none describes is refused as one ic-git does not sign
/// blind.
pub fn consent_message(req: ConsentMessageRequest, describe: &[Describe]) -> ConsentMessageResponse {
    ic_dev_kit_rs::icrc21::consent_message(req, "ic-git", describe)
}
