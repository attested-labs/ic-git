//! A site's own domains (docs/TENANCY.md, "Custom domains"): what a name
//! must be to be one, and the DNS record that shows a repo may hold it.
//! The git side keeps the names and checks each by `check`; the authority
//! checks them by the same rule before it looks up their proof
//! (ic_git_authority::dns_proof). Pure: no calls.

/// A name as the git side keeps it: without the space around it or a
/// trailing dot, in lowercase.
pub fn normalize(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The IC's own domains, under which a host names a canister by its id,
/// and the local one. No site's domain is under them. The list is what
/// the gateways answered at when it was written, and they add to it
/// (`icp.net` came after the first six), so `check` also refuses
/// any name with a canister id for a label, whatever it is under.
pub const RESERVED: [&str; 8] = ["icp0.io", "ic0.app", "icp-api.io", "icp1.io", "icp2.io", "icp.net", "internetcomputer.org", "localhost"];

/// A domain a site may be served at: a DNS name as it would be looked up
/// (lowercase, no trailing dot), of at least two labels, that is no IP
/// address, is under none of `RESERVED`, and has no label that is a
/// principal as text, alone or after a `--` (a gateway drops what is
/// before the last one, so `x--<id>` names the canister as `<id>` does):
/// a host with one is how a gateway names a canister, this one included,
/// and a site that held it would be served in the canister's place there.
pub fn check(d: &str) -> Result<(), String> {
    if d.len() > 253 {
        return Err("a domain is at most 253 characters".to_string());
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("{d:?} is not a domain: it has one label"));
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return Err(format!("{d:?} is not a domain: a label is empty or longer than 63 characters"));
        }
        if !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(format!("{d:?} is not a domain as looked up: lowercase letters, digits and hyphens only"));
        }
        if l.starts_with('-') || l.ends_with('-') {
            return Err(format!("{d:?} is not a domain: a label starts or ends with a hyphen"));
        }
    }
    if labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("{d:?} is an IP address, not a domain"));
    }
    if RESERVED.iter().any(|r| d == *r || d.strip_suffix(r).is_some_and(|rest| rest.ends_with('.'))) {
        return Err(format!("{d:?} is under one of the IC's own domains, where a host names a canister by its id"));
    }
    let ids = labels.iter().filter_map(|l| l.rsplit("--").next());
    if let Some(id) = ids.into_iter().find(|id| candid::Principal::from_text(id).is_ok()) {
        return Err(format!("{d:?} has a canister id for a label ({id}): such a host names a canister, and is no site's domain"));
    }
    Ok(())
}

/// The label the proof is under: a TXT record at `_ic-git.<domain>` that
/// names the repo. A domain's owner writes it where the domain's other
/// records are; no one else can.
pub const PROOF_LABEL: &str = "_ic-git";

/// The name whose TXT record proves a repo may hold `domain`, a name
/// `check` takes.
pub fn proof_name(domain: &str) -> String {
    format!("{PROOF_LABEL}.{domain}")
}
