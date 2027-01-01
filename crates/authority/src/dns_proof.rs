//! The proof that a repo may hold a domain (docs/TENANCY.md, "Custom
//! domains"): a TXT record at `_ic-git.<domain>` that reads the repo's
//! name, as two public DNS-over-HTTPS resolvers both answer it, asked
//! through the IC's HTTPS outcalls. Only the domain's owner can write the
//! record. Until 2026-12 a domain was the first repo's to name it (an
//! audit medium): a repo could take a domain whose owner had not named it
//! yet, and where the domain's DNS already led to the git canister, have
//! the boundary nodes register it (they ask no one who) and serve its own
//! site there under a certificate the IC had issued for it.
//!
//! Every replica makes the lookup and the subnet agrees on one answer, so
//! `transform` keeps only what each replica's answer has in common: the
//! DNS status and the TXT strings, sorted. The TTLs, the resolver's
//! comment and the headers, which differ from one replica to the next,
//! are dropped. The two resolvers are run apart, so neither alone can
//! give a repo a domain; and a DNS change takes a while to reach both, so
//! a record one has and the other not yet is refused, to be asked again.

use candid::{CandidType, Nat, Principal};
use ic_git_types::domains::proof_name;
use serde::{Deserialize, Serialize};

/// The resolvers asked, by base URL; the query is `?name=<name>&type=TXT`
/// and the answer DNS JSON. Google's and Cloudflare's, the two most used.
const DEFAULT_RESOLVERS: [&str; 2] = ["https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"];

/// Where the lookups go: `DEFAULT_RESOLVERS`, unless the build names
/// others in `IC_GIT_DOH` (base URLs, comma-separated), which the local
/// e2e does to answer them from a stand-in it runs. A release is built
/// without it (tools/reproducible-build.sh sets nothing of the kind, and
/// the container sees no variable of the host's), and a build with it
/// would not have a release's hash.
pub fn resolvers() -> Vec<&'static str> {
    match option_env!("IC_GIT_DOH") {
        Some(list) if !list.trim().is_empty() => list.split(',').map(str::trim).collect(),
        _ => DEFAULT_RESOLVERS.to_vec(),
    }
}

/// How much of an answer is read: a TXT lookup's DNS JSON is a few
/// hundred bytes. A longer one fails the lookup, and the outcall is
/// priced by this bound, not by what comes back.
pub const MAX_ANSWER_BYTES: u64 = 4096;

/// The method the replicas run on each answer before they compare them.
pub const TRANSFORM_METHOD: &str = "dns_transform";

/// What a lookup found: the DNS status (0 is an answer, 3 no such name)
/// and the text of each TXT record, sorted and without repeats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lookup {
    pub status: u32,
    pub txt: Vec<String>,
}

/// A resolver's DNS JSON, as a `Lookup`. Only the answers of type 16
/// (TXT) count; a CNAME on the way to them is followed by the resolver.
pub fn parse_doh(body: &[u8]) -> Result<Lookup, String> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "the answer is not DNS JSON".to_string())?;
    let status = v.get("Status").and_then(|s| s.as_u64()).ok_or("the answer has no DNS status")?;
    let status = u32::try_from(status).map_err(|_| "the answer's DNS status is out of range".to_string())?;
    let mut txt: Vec<String> = v
        .get("Answer")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter(|a| a.get("type").and_then(|t| t.as_u64()) == Some(16))
        .filter_map(|a| a.get("data").and_then(|d| d.as_str()))
        .map(txt_data)
        .collect();
    txt.sort();
    txt.dedup();
    Ok(Lookup { status, txt })
}

/// A TXT record's text from a resolver's `data`. Cloudflare writes the
/// record's strings quoted (`"a" "b"`, with `\"`, `\\` and `\DDD` as
/// escapes), Google the text bare. A record of several strings reads as
/// their concatenation.
fn txt_data(data: &str) -> String {
    let data = data.trim();
    if !data.starts_with('"') {
        return data.to_string();
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut inside = false;
    let mut it = data.bytes().peekable();
    while let Some(b) = it.next() {
        match (inside, b) {
            (false, b'"') => inside = true,
            (false, _) => {}
            (true, b'"') => inside = false,
            (true, b'\\') => {
                let mut digits = Vec::new();
                while digits.len() < 3 && it.peek().is_some_and(u8::is_ascii_digit) {
                    digits.push(it.next().unwrap_or(b'0') - b'0');
                }
                if digits.len() == 3 {
                    let n = digits.iter().fold(0u32, |n, d| n * 10 + u32::from(*d));
                    bytes.push(u8::try_from(n).unwrap_or(b'?'));
                } else if digits.is_empty() {
                    if let Some(next) = it.next() {
                        bytes.push(next);
                    }
                } else {
                    bytes.extend(digits.iter().map(|d| d + b'0'));
                }
            }
            (true, b) => bytes.push(b),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

// --- the outcall's types (the management canister's http_request) -----------

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HttpRequestResult {
    pub status: Nat,
    pub headers: Vec<HttpHeader>,
    pub body: Vec<u8>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct TransformArgs {
    pub response: HttpRequestResult,
    pub context: Vec<u8>,
}

candid::define_function!(pub TransformFunc : (TransformArgs) -> (HttpRequestResult) query);

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct TransformContext {
    pub function: TransformFunc,
    pub context: Vec<u8>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub enum HttpMethod {
    #[serde(rename = "get")]
    Get,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct HttpRequestArgs {
    pub url: String,
    pub max_response_bytes: Option<u64>,
    pub method: HttpMethod,
    pub headers: Vec<HttpHeader>,
    pub body: Option<Vec<u8>>,
    pub transform: Option<TransformContext>,
}

/// What the replicas compare of an answer: its HTTP status, and for a
/// 200 the `Lookup` it holds as JSON (or why it holds none). Nothing
/// else: no header, no TTL, no comment, and the TXT strings sorted.
pub fn transform(args: TransformArgs) -> HttpRequestResult {
    let ok = args.response.status == 200u32;
    let body = if !ok {
        Vec::new()
    } else {
        match parse_doh(&args.response.body) {
            Ok(lookup) => serde_json::to_vec(&lookup).unwrap_or_default(),
            Err(e) => serde_json::to_vec(&serde_json::json!({ "error": e })).unwrap_or_default(),
        }
    };
    HttpRequestResult {
        status: args.response.status,
        headers: Vec::new(),
        body,
    }
}

/// A transformed answer, as the lookup it holds.
#[cfg_attr(all(feature = "testing", not(test)), allow(dead_code))]
fn read_transformed(r: &HttpRequestResult) -> Result<Lookup, String> {
    if r.status != 200u32 {
        return Err(format!("HTTP {}", r.status));
    }
    if let Ok(lookup) = serde_json::from_slice::<Lookup>(&r.body) {
        return Ok(lookup);
    }
    let why = serde_json::from_slice::<serde_json::Value>(&r.body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string));
    Err(why.unwrap_or_else(|| "an answer that could not be read".to_string()))
}

/// The lookup of `name`'s TXT records at the resolver `base`.
pub fn request(base: &str, name: &str, me: Principal) -> HttpRequestArgs {
    HttpRequestArgs {
        url: format!("{base}?name={name}&type=TXT"),
        max_response_bytes: Some(MAX_ANSWER_BYTES),
        method: HttpMethod::Get,
        headers: vec![HttpHeader {
            name: "accept".into(),
            value: "application/dns-json".into(),
        }],
        body: None,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: me,
                method: TRANSFORM_METHOD.into(),
            }),
            context: Vec::new(),
        }),
    }
}

/// The size an outcall is priced by: its URL, headers, body and transform
/// (the interface specification's `request_size`).
pub fn request_size(r: &HttpRequestArgs) -> u64 {
    let headers: usize = r.headers.iter().map(|h| h.name.len() + h.value.len()).sum();
    let transform = r.transform.as_ref().map_or(0, |t| t.function.0.method.len() + t.context.len());
    (r.url.len() + headers + r.body.as_ref().map_or(0, Vec::len) + transform) as u64
}

/// The longest name a lookup is made for: `_ic-git.` and a domain of the
/// most `domains::check` takes.
const LONGEST_NAME: usize = ic_git_types::domains::PROOF_LABEL.len() + 1 + 253;

/// The lookups, as tenancy::set_site_domains makes them: the HTTPS
/// outcalls here, and stand-ins in the tests.
pub(crate) trait Dns {
    /// The resolvers' base URLs, each asked for every name.
    fn resolvers(&self) -> Vec<&'static str>;
    /// What one lookup costs, in cycles, at most: it is charged before
    /// the lookup is made.
    fn cost(&self) -> u64;
    /// `name`'s TXT records, as the resolver at `base` answers them.
    async fn txt(&self, base: &'static str, name: &str) -> Result<Lookup, String>;
}

/// The HTTPS outcalls.
pub(crate) struct Outcalls;

impl Dns for Outcalls {
    fn resolvers(&self) -> Vec<&'static str> {
        resolvers()
    }

    /// The price of the longest lookup at the costliest resolver, on this
    /// canister's subnet.
    fn cost(&self) -> u64 {
        let me = ic_cdk::api::canister_self();
        let longest = "x".repeat(LONGEST_NAME);
        resolvers()
            .into_iter()
            .map(|base| {
                let size = request_size(&request(base, &longest, me));
                u64::try_from(ic_cdk::api::cost_http_request(size, MAX_ANSWER_BYTES)).unwrap_or(u64::MAX)
            })
            .max()
            .unwrap_or(0)
    }

    async fn txt(&self, base: &'static str, name: &str) -> Result<Lookup, String> {
        outcall(base, name).await
    }
}

#[cfg(not(any(test, feature = "testing")))]
async fn outcall(base: &str, name: &str) -> Result<Lookup, String> {
    use ic_cdk::call::Call;
    let args = request(base, name, ic_cdk::api::canister_self());
    let cycles = ic_cdk::api::cost_http_request(request_size(&args), MAX_ANSWER_BYTES);
    let reply = Call::unbounded_wait(Principal::management_canister(), "http_request")
        .with_arg(&args)
        .with_cycles(cycles)
        .await
        .map_err(|e| format!("{e}"))?
        .candid::<HttpRequestResult>()
        .map_err(|e| format!("an answer that could not be decoded: {e}"))?;
    read_transformed(&reply)
}

#[cfg(any(test, feature = "testing"))]
async fn outcall(_base: &str, _name: &str) -> Result<Lookup, String> {
    Err("no outcalls off the IC".to_string())
}

/// The host of a resolver's base URL, for messages.
fn host(base: &str) -> &str {
    let rest = base.split_once("://").map_or(base, |(_, r)| r);
    rest.split(['/', '?']).next().unwrap_or(rest)
}

/// Does every resolver answer `_ic-git.<domain>` with a TXT record that
/// reads `repo`? Returns how many lookups were made with the verdict: a
/// lookup that fails ends the asking.
pub(crate) async fn prove<D: Dns>(dns: &D, domain: &str, repo: &str) -> (usize, Result<(), String>) {
    let name = proof_name(domain);
    let mut made = 0;
    let mut found: Vec<&str> = Vec::new();
    let mut not: Vec<(&str, Lookup)> = Vec::new();
    for base in dns.resolvers() {
        made += 1;
        match dns.txt(base, &name).await {
            Err(e) => {
                return (made, Err(format!("{domain}: the lookup of {name} at {} failed ({e}); try again", host(base))));
            }
            Ok(l) if l.status == 0 && l.txt.iter().any(|t| t == repo) => found.push(host(base)),
            Ok(l) => not.push((host(base), l)),
        }
    }
    if not.is_empty() {
        return (made, Ok(()));
    }
    let what = |l: &Lookup| match (l.status, l.txt.is_empty()) {
        (3, _) => "no such name".to_string(),
        (0, true) => "no TXT record".to_string(),
        (0, false) => format!("{:?}", l.txt),
        (s, _) => format!("DNS status {s}"),
    };
    let each = not.iter().map(|(h, l)| format!("{h}: {}", what(l))).collect::<Vec<_>>().join("; ");
    let err = if found.is_empty() {
        format!(
            "{domain} is not shown to be this site's: a TXT record at {name} that reads {repo:?} proves it, \
             and its owner writes it where the domain's other records are ({each})"
        )
    } else {
        format!(
            "{domain}: {} finds the TXT record at {name} that reads {repo:?}, and not yet {each}; \
             a DNS change takes a while to reach every resolver, so try again in a few minutes",
            found.join(" and ")
        )
    };
    (made, Err(err))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the two resolvers answer, as they did on 2026-12-05 for
    /// `_canister-id.evm-test.jesse.glass` and a name that is not there.
    const GOOGLE: &str = r#"{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{"name":"_canister-id.evm-test.jesse.glass.","type":16}],"Answer":[{"name":"_canister-id.evm-test.jesse.glass.","type":16,"TTL":300,"data":"34koz-jyaaa-aaaab-ahejq-cai"}],"Comment":"Response from 205.251.198.247."}"#;
    const CLOUDFLARE: &str = r#"{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{"name":"_canister-id.evm-test.jesse.glass","type":16}],"Answer":[{"name":"_canister-id.evm-test.jesse.glass","type":16,"TTL":300,"data":"\"34koz-jyaaa-aaaab-ahejq-cai\""}]}"#;
    const NXDOMAIN: &str = r#"{"Status":3,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,"Question":[{"name":"_ic-git.nope.invalid.","type":16}],"Authority":[{"name":".","type":6,"TTL":86284,"data":"a.root-servers.net. nstld.verisign-grs.com. 2026120501 1800 900 604800 86400"}]}"#;

    #[test]
    fn both_resolvers_answers_read_alike() {
        let want = Lookup {
            status: 0,
            txt: vec!["34koz-jyaaa-aaaab-ahejq-cai".into()],
        };
        assert_eq!(parse_doh(GOOGLE.as_bytes()), Ok(want.clone()));
        assert_eq!(parse_doh(CLOUDFLARE.as_bytes()), Ok(want));
        assert_eq!(parse_doh(NXDOMAIN.as_bytes()), Ok(Lookup { status: 3, txt: vec![] }));
        assert!(parse_doh(b"<html>").is_err());
        assert!(parse_doh(br#"{"Answer":[]}"#).is_err(), "no status");
    }

    #[test]
    fn a_quoted_record_reads_as_its_text() {
        assert_eq!(txt_data(r#""app""#), "app");
        assert_eq!(txt_data(r#""v=spf1 " "include:x ~all""#), "v=spf1 include:x ~all", "strings concatenated");
        assert_eq!(txt_data(r#""a\"b\\c""#), r#"a"b\c"#);
        assert_eq!(txt_data(r#""a\032b""#), "a b", "a decimal escape");
        assert_eq!(txt_data("bare text"), "bare text");
    }

    /// Two replicas' answers that differ in TTL, comment, headers and the
    /// order of their records come out of the transform the same.
    #[test]
    fn the_transform_keeps_what_every_replica_has() {
        let a = r#"{"Status":0,"Answer":[{"type":16,"TTL":300,"data":"b"},{"type":16,"TTL":300,"data":"a"},{"type":5,"TTL":1,"data":"x.example."}],"Comment":"one"}"#;
        let b = r#"{"Status":0,"Answer":[{"type":16,"TTL":17,"data":"\"a\""},{"type":16,"TTL":17,"data":"\"b\""}],"Comment":"two"}"#;
        let answer = |body: &str, header: &str| TransformArgs {
            response: HttpRequestResult {
                status: Nat::from(200u32),
                headers: vec![HttpHeader { name: "date".into(), value: header.into() }],
                body: body.as_bytes().to_vec(),
            },
            context: vec![],
        };
        let (x, y) = (transform(answer(a, "Sat")), transform(answer(b, "Sun")));
        assert_eq!(x, y);
        assert!(x.headers.is_empty());
        assert_eq!(read_transformed(&x), Ok(Lookup { status: 0, txt: vec!["a".into(), "b".into()] }));
        let failed = transform(TransformArgs {
            response: HttpRequestResult { status: Nat::from(503u32), headers: vec![], body: b"busy, try later".to_vec() },
            context: vec![],
        });
        assert!(failed.body.is_empty(), "a failure's body may differ between replicas");
        assert_eq!(read_transformed(&failed), Err("HTTP 503".into()));
        let junk = transform(answer("<html>", "Sat"));
        assert_eq!(read_transformed(&junk), Err("the answer is not DNS JSON".into()));
    }

    #[test]
    fn a_lookup_asks_for_the_proof_name_and_is_priced_by_its_size() {
        let me = Principal::from_slice(&[1; 10]);
        let r = request("https://dns.google/resolve", "_ic-git.app.example", me);
        assert_eq!(r.url, "https://dns.google/resolve?name=_ic-git.app.example&type=TXT");
        assert_eq!(r.max_response_bytes, Some(MAX_ANSWER_BYTES));
        assert_eq!(r.transform.as_ref().unwrap().function.0.method, TRANSFORM_METHOD);
        assert_eq!(request_size(&r), (r.url.len() + "accept".len() + "application/dns-json".len() + TRANSFORM_METHOD.len()) as u64);
        assert_eq!(host("https://cloudflare-dns.com/dns-query"), "cloudflare-dns.com");
        assert_eq!(host("http://127.0.0.1:8053/a"), "127.0.0.1:8053");
        assert_eq!(resolvers(), DEFAULT_RESOLVERS.to_vec(), "a test build names no others");
    }

    /// Resolvers that answer from a table, by resolver and name.
    pub(crate) struct Table(pub Vec<(&'static str, &'static str, Result<Lookup, String>)>, pub std::cell::RefCell<Vec<String>>);

    impl Dns for Table {
        fn resolvers(&self) -> Vec<&'static str> {
            vec!["https://one.example/q", "https://two.example/q"]
        }
        fn cost(&self) -> u64 {
            7
        }
        async fn txt(&self, base: &'static str, name: &str) -> Result<Lookup, String> {
            self.1.borrow_mut().push(format!("{} {name}", host(base)));
            self.0
                .iter()
                .find(|(b, n, _)| *b == host(base) && *n == name)
                .map(|(_, _, l)| l.clone())
                .unwrap_or(Ok(Lookup { status: 3, txt: vec![] }))
        }
    }

    fn has(txt: &[&str]) -> Result<Lookup, String> {
        Ok(Lookup { status: 0, txt: txt.iter().map(|t| t.to_string()).collect() })
    }

    #[test]
    fn a_domain_is_proven_only_when_both_resolvers_find_the_repo() {
        let block_on = futures::executor::block_on;
        let n = "_ic-git.app.example";
        let both = Table(vec![("one.example", n, has(&["other", "web"])), ("two.example", n, has(&["web"]))], Default::default());
        assert_eq!(block_on(prove(&both, "app.example", "web")), (2, Ok(())));
        assert_eq!(*both.1.borrow(), ["one.example _ic-git.app.example", "two.example _ic-git.app.example"]);

        let (made, e) = block_on(prove(&both, "app.example", "webx"));
        assert_eq!(made, 2);
        let e = e.unwrap_err();
        assert!(e.contains("is not shown to be this site's") && e.contains(r#"reads "webx""#) && e.contains("_ic-git.app.example"), "{e}");

        let one = Table(vec![("one.example", n, has(&["web"])), ("two.example", n, Ok(Lookup { status: 3, txt: vec![] }))], Default::default());
        let e = block_on(prove(&one, "app.example", "web")).1.unwrap_err();
        assert!(e.contains("one.example finds") && e.contains("two.example: no such name") && e.contains("try again in a few minutes"), "{e}");

        let none = Table(vec![], Default::default());
        let e = block_on(prove(&none, "app.example", "web")).1.unwrap_err();
        assert!(e.contains("one.example: no such name; two.example: no such name"), "{e}");

        let failing = Table(vec![("one.example", n, Err("SysTransient: timeout".into()))], Default::default());
        let (made, e) = block_on(prove(&failing, "app.example", "web"));
        assert_eq!(made, 1, "a failed lookup ends the asking");
        assert!(e.unwrap_err().contains("the lookup of _ic-git.app.example at one.example failed (SysTransient: timeout); try again"));

        let elsewhere = Table(vec![("one.example", n, Ok(Lookup { status: 2, txt: vec!["web".into()] })), ("two.example", n, has(&["web"]))], Default::default());
        assert!(block_on(prove(&elsewhere, "app.example", "web")).1.unwrap_err().contains("DNS status 2"), "an answer that is no answer proves nothing");
    }
}
