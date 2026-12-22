//! receive-pack: push command parsing, validation, and report-status
//! (milestone 3). Pack decoding lives in pack.rs next to the encoder.
//!
//! Flow: parse "old-oid new-oid refname" commands, read the trailing
//! packfile and check each command against it and the store: old-value
//! match, connectivity (every object reachable from the new tip exists),
//! and fast-forward (`prepare`, metered: before the push is charged, so
//! the charge is for all of it). Then, once it is charged, store the
//! pack's objects and apply the commands that passed, the old value
//! matched again (`handle`). The reply is a report-status body; auth
//! happens in lib.rs before this module is reached.
//!
//! A signed push (signed_push.rs) sends a push certificate instead of the
//! plain command list, and its commands are the `<old> <new> <ref>` lines
//! inside the certificate. `parse_request` reads either form, so lib.rs can
//! check the signature before the push is charged or its pack is read, and
//! the commands that run are exactly the ones that were signed.

use crate::jobs;
use crate::object;
use crate::pack;
use crate::signed_push::{self, PushCert};
use crate::smart_http::{parse_pkt_lines, pkt_line, FLUSH_PKT, ZERO_OID};
use crate::store::{self, ObjectType, Oid};
use crate::upload;
use std::collections::BTreeSet;

struct Command {
    old: Option<Oid>,
    new: Option<Oid>,
    refname: String,
}

/// A parsed receive-pack request: the commands to run, the certificate
/// they came in if the push was signed, and where the packfile starts; or
/// what an upload asks (upload.rs), with its payload where a pack would
/// be. A request of no commands at all is an upload's batch: its pack is
/// stored and no ref moves.
pub struct Request {
    commands: Vec<Command>,
    pub cert: Option<PushCert>,
    pack_start: usize,
    op: Option<upload::Op>,
}

/// The most commands one push may carry. Each is work before the charge
/// (a ref read, and the walks its tip asks for) and after it, where
/// nothing is metered (`handle`: the ref read again and written, a line
/// of the report, the repo's pull requests looked at): a request of 2
/// MiB holds some twenty thousand command lines, and the work of a push
/// should be that of what it brings. 500 is more than a push of a
/// working repo names (git sends a command only for a ref that changes;
/// the upload tool and the end-to-end pass send one), a mirror of a repo
/// with more branches and tags than that goes in several pushes, and it
/// keeps the unmetered part of a push to a few hundred ref writes. A
/// request past it is refused where it is read (`parse_request`), as one
/// that does not parse is.
pub const MAX_COMMANDS: usize = 500;

fn too_many(commands: usize) -> Result<(), String> {
    match commands > MAX_COMMANDS {
        true => Err(format!("a push of {commands} refs: the most one push sets or deletes is {MAX_COMMANDS}; push them in several")),
        false => Ok(()),
    }
}

pub fn parse_request(body: &[u8]) -> Result<Request, String> {
    let (lines, pack_start) = parse_pkt_lines(body)?;
    if let Some(op) = lines.first().and_then(|l| upload::parse_op(l)) {
        // One line, then the flush the payload follows.
        if lines.len() != 2 || !lines[1].is_empty() {
            return Err("a request of uploads is one line and a flush".to_string());
        }
        return Ok(Request { commands: Vec::new(), cert: None, pack_start, op: Some(op?) });
    }
    let signed = lines
        .first()
        .is_some_and(|l| l.starts_with(b"push-cert\0") || l.as_slice() == b"push-cert\n");
    if !signed {
        let mut commands = Vec::new();
        for line in &lines {
            if line.is_empty() {
                break; // flush ends the command section
            }
            let line = std::str::from_utf8(line).map_err(|_| "non-utf8 command")?;
            // Capabilities ride after NUL on the first command line.
            let line = line.split_once('\0').map_or(line, |(cmd, _caps)| cmd);
            commands.push(parse_command(line)?);
            too_many(commands.len())?;
        }
        return Ok(Request { commands, cert: None, pack_start, op: None });
    }
    // The certificate's lines run from after `push-cert` to `push-cert-end`.
    let end = lines
        .iter()
        .position(|l| l.as_slice() == b"push-cert-end\n")
        .ok_or("push certificate without push-cert-end")?;
    let cert = signed_push::parse_cert(&lines[1..end].concat())?;
    too_many(cert.commands.len())?;
    let commands = cert
        .commands
        .iter()
        .map(|l| parse_command(l))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Request { commands, cert: Some(cert), pack_start, op: None })
}

fn parse_command(line: &str) -> Result<Command, String> {
    let mut parts = line.trim_end().splitn(3, ' ');
    let (old, new, refname) = (
        parts.next().ok_or("short command")?,
        parts.next().ok_or("short command")?,
        parts.next().ok_or("short command")?,
    );
    let parse = |hex: &str| -> Result<Option<Oid>, String> {
        if hex == ZERO_OID {
            Ok(None)
        } else {
            store::parse_oid(hex).map(Some)
        }
    };
    // The store keeps only names git takes, under refs/ (`store::set_ref`,
    // `check_ref_name`). Said here, where the request is read and nothing
    // has been charged: `handle` took a command for applicable once
    // `check_command` passed it, which never looked at the name, so a push
    // naming `HEAD` or `main` trapped there, after its owner had paid for
    // it. A deletion is held to the prefix only, so a ref kept before the
    // rules can still be deleted.
    if new == ZERO_OID {
        if !refname.starts_with("refs/") {
            return Err(format!("{refname}: a ref is pushed under refs/ (refs/heads/..., refs/tags/...)"));
        }
    } else {
        store::check_ref_name(refname)?;
    }
    Ok(Command {
        old: parse(old)?,
        new: parse(new)?,
        refname: refname.to_string(),
    })
}

/// How many commits one push's fast-forward checks may load between them.
/// A fast-forward is found within the commits the push brought; it is a
/// push that is none, or one of a ref far behind, that walks on, and a
/// push may name any number of refs.
pub const ANCESTRY_WALK: usize = 100_000;

/// What one push's commands share (`check_command`), so that the work of
/// a push is that of what it brings and not of what the repo holds times
/// the refs it names.
///
/// Until 2026-11 each command walked every object the repo's refs reach,
/// trees and blobs with the commits, to know where its own walk could
/// stop, and each walked the new tip's history again to see the old one
/// in it. A push of a thousand refs, which is a few kilobytes and is
/// charged as that, was a thousand walks of the whole repo.
struct Walk<'a> {
    repo: &'a str,
    /// Where the objects are read: the push's pack, then the store.
    objects: pack::Objects<'a>,
    /// Objects known to be whole, each with the type it is stored as: the
    /// history the repo's refs reach, read at the first command that
    /// needs it (a push of deletes never does), and what this push's
    /// commands have walked since. The type is what `check_one` asks of
    /// a branch's tip, so no tip is read a second time to learn it.
    known: Option<std::collections::BTreeMap<Oid, ObjectType>>,
    /// What is left of `ANCESTRY_WALK`.
    ancestry: usize,
    /// The refs as the push's commands checked so far would leave them:
    /// a command is checked against what the ones before it do (a delete
    /// and a create of one ref, in one push).
    refs: std::collections::BTreeMap<String, Option<Oid>>,
}

impl<'a> Walk<'a> {
    fn new(repo: &'a str, objects: pack::Objects<'a>) -> Self {
        Walk { repo, objects, known: None, ancestry: ANCESTRY_WALK, refs: Default::default() }
    }

    /// `refname` as the commands checked so far would leave it.
    fn current(&self, refname: &str) -> Option<Oid> {
        match self.refs.get(refname) {
            Some(value) => *value,
            None => store::get_ref(self.repo, refname),
        }
    }

    /// Is everything `new` reaches there? `Err` when `work` stops the
    /// walk (pack::connected_in).
    fn connected(&mut self, new: &Oid, work: &mut store::Work) -> Result<Result<(), String>, String> {
        if self.known.is_none() {
            // The refs, and the tips staged for the repo (upload.rs), which
            // were shown whole as a ref's tip is when it is set.
            let tips: Vec<Oid> = store::list_refs(self.repo).into_iter().map(|(_, o)| o).chain(upload::staged_tips(self.repo)).collect();
            self.known = Some(pack::history_in(self.objects, &tips, work)?);
        }
        let known = self.known.as_mut().expect("read above");
        pack::connected_in(self.objects, new, known, work)
    }

    /// Is `old` an ancestor of `new`? Parents only, nearest first, so the
    /// tip a fast-forward builds on is met within the commits it adds;
    /// non-commit objects end their branch of the walk. `None` when the
    /// push's walks ran out before it was found; `Err` when `work` stops
    /// it.
    fn is_ancestor(&mut self, old: &Oid, new: &Oid, work: &mut store::Work) -> Result<Option<bool>, String> {
        let mut visited: BTreeSet<Oid> = BTreeSet::new();
        let mut queue: std::collections::VecDeque<Oid> = [*new].into();
        while let Some(oid) = queue.pop_front() {
            if oid == *old {
                return Ok(Some(true));
            }
            if !visited.insert(oid) {
                continue;
            }
            if self.ancestry == 0 {
                return Ok(None);
            }
            self.ancestry -= 1;
            work(0)?;
            // The type is read off the stored value, so a blob a ref is
            // moved to is not inflated to learn it is no commit. The
            // value's bytes are work whatever its type: it is read whole.
            let Some(stored) = self.objects.get(&oid) else { continue };
            work(stored.zlib().len())?;
            if stored.object_type == ObjectType::Commit {
                if let Ok(refs) = object::commit_refs(&stored.content_metered(work)?) {
                    queue.extend(refs.parents);
                }
            }
        }
        Ok(Some(false))
    }
}

/// What of a command is checked again when it is applied, the push being
/// charged by then: the ref, `current`, still holds the old value the
/// command names (another push may have moved it while the authority
/// answered), and the deploy branch, which a push does not delete.
fn still_applies(repo: &str, cmd: &Command, current: Option<Oid>) -> Result<(), String> {
    if current != cmd.old {
        return Err("ref changed since advertisement".into());
    }
    // A delete. The deploy branch is not deleted by a push: the
    // fast-forward rule below holds a ref only while it exists, so a
    // delete and a create, in one push or two, put any history on it. On
    // the branch the site and the deploys follow that is the rule undone;
    // on any other it is how a branch is rewritten here, and the
    // old-value match is the whole check.
    if cmd.new.is_none() && jobs::deploy_branch(repo).as_deref() == Some(cmd.refname.as_str()) {
        return Err("the deploy branch is not deleted by a push: its history only moves forward".into());
    }
    Ok(())
}

/// A command's verdict, before the push is charged: `Ok(Err)` names why
/// it is refused, and `Err` is `work` stopping the walk, which refuses
/// the whole push. A verdict holds when the command is applied, if its
/// ref has not moved since (`still_applies`): what it found in the store
/// stays there, since nothing is ever taken out of it.
///
/// The meter is asked at every command, before anything is read for it.
/// Until 2026-12 a command whose tip an earlier one had walked never
/// reached the meter (the walk stops at once at a known tip), and each
/// read that tip's whole stored value to learn its type: a few kilobytes
/// of commands naming new branches at one large commit read it hundreds
/// of times over, unseen, and could take the message past its limit
/// before the charge (an audit high).
fn check_command(walk: &mut Walk, cmd: &Command, work: &mut store::Work) -> Result<Result<(), String>, String> {
    work(0)?;
    let verdict = check_one(walk, cmd, work)?;
    if verdict.is_ok() {
        walk.refs.insert(cmd.refname.clone(), cmd.new);
    }
    Ok(verdict)
}

fn check_one(walk: &mut Walk, cmd: &Command, work: &mut store::Work) -> Result<Result<(), String>, String> {
    if let Err(e) = still_applies(walk.repo, cmd, walk.current(&cmd.refname)) {
        return Ok(Err(e));
    }
    let Some(new) = cmd.new else { return Ok(Ok(())) };
    // Connectivity: everything reachable from the new tip must exist now;
    // the history the refs reach bounds the walk to what this push
    // introduced.
    if let Err(e) = walk.connected(&new, work)? {
        return Ok(Err(format!("missing objects: {e}")));
    }
    // Branch tips must be commits (git refuses e.g. `push <blob>:refs/heads/x`;
    // an advertised head that isn't a commit breaks clone/fetch clients).
    // The type is the one the walks read it as (`Walk::known`): the tip
    // is among what is known once it is connected, and its value is not
    // read here.
    if cmd.refname.starts_with("refs/heads/") {
        let tip_type = walk.known.as_ref().and_then(|k| k.get(&new)).copied().expect("connectivity checked");
        if tip_type != ObjectType::Commit {
            return Ok(Err(format!(
                "branch tip must be a commit, not a {}",
                tip_type.as_str()
            )));
        }
    }
    if let Some(old) = cmd.old {
        match walk.is_ancestor(&old, &new, work)? {
            Some(true) => {}
            Some(false) => return Ok(Err("non-fast-forward".into())),
            None => {
                return Ok(Err(format!(
                    "not found to be a fast-forward within the {ANCESTRY_WALK} commits a push's checks may walk; if it is one, push fewer refs or fewer commits at once"
                )))
            }
        }
    }
    Ok(Ok(()))
}

/// Result of a receive-pack request: the report-status body to return, plus
/// the commit to deploy if the push moved the repo's deploy branch (its HEAD
/// symref target), a deploy config exists and no votes are required. The
/// caller runs the deploy.
pub struct Outcome {
    pub report: Vec<u8>,
    pub deploy_commit: Option<Oid>,
}

/// A report-status that refuses the whole push, before anything is read:
/// `unpack refused`, then `ng <ref> <reason>` for every command. This is
/// how a refusal reaches the pusher -- git prints each as
/// `! [remote rejected] <ref> (<reason>)` -- whereas the body of a non-200
/// reply is dropped for a bare "HTTP 403". With no command to name (an
/// unparseable request), the reason rides on the unpack line instead, which
/// git prints as `unpack failed: <reason>`. Newlines in `reason` are folded.
pub fn refuse(request: &Result<Request, String>, reason: &str) -> Vec<u8> {
    let reason = reason.replace('\n', " ");
    let commands = request.as_ref().map(|r| r.commands.as_slice()).unwrap_or(&[]);
    if commands.is_empty() {
        let mut report = pkt_line(format!("unpack {reason}\n").as_bytes());
        report.extend_from_slice(FLUSH_PKT);
        return report;
    }
    let mut report = pkt_line(b"unpack refused\n");
    for cmd in commands {
        report.extend_from_slice(&pkt_line(format!("ng {} {reason}\n", cmd.refname).as_bytes()));
    }
    report.extend_from_slice(FLUSH_PKT);
    report
}

/// The request's pack, resolved and measured and not yet stored
/// (pack::prepare), for the caller to charge by before `handle` stores it.
/// `None` for a push of pure deletes, which carries no pack. An unreadable
/// pack is the report-status that says so: `unpack <why>`, and `ng` for
/// every command.
///
/// Each command is checked here too, against the pack and the store
/// (`check_command`): the walks of the repo's history and of what the
/// push brings are work the push is charged for, as the read is. Until
/// 2026-11 they ran after the charge, unmetered, at every push that set a
/// ref: a push charged for a few hundred bytes walked the whole history,
/// and a writer who had stored a few commits behind a megabyte of empty
/// deflate blocks made every later push cost the canister billions of
/// instructions, or trap.
///
/// A push that moves the deploy branch of a repo with a deploy config has
/// its deploy job measured here too (`Checked::job`): the commit and the
/// trees on each leg's path are read and inflated, work the push is
/// charged for as it is for the rest. Until 2026-12 the measurement ran
/// after this, unmetered, and a commit of a megabyte of message or a deep
/// path of large trees could take the message to its limit, rolling the
/// push back uncharged.
///
/// `check` is asked before each step of the work whether it may go on
/// (pack::Meter); a refusal, like a pack that cannot be read, is the
/// report git shows, with the instructions the work took.
pub fn prepare(repo: &str, request: &Request, body: &[u8], check: &mut dyn FnMut(pack::Progress) -> Result<(), String>) -> Result<Checked, (Vec<u8>, u64)> {
    let mut meter = pack::Meter::new(check);
    read_and_check(repo, request, body, &mut meter).map_err(|e| {
        let mut report = pkt_line(format!("unpack {}\n", e.replace('\n', " ")).as_bytes());
        for cmd in &request.commands {
            report.extend_from_slice(&pkt_line(format!("ng {} unpacker error\n", cmd.refname).as_bytes()));
        }
        report.extend_from_slice(FLUSH_PKT);
        (report, meter.instructions())
    })
}

fn read_and_check(repo: &str, request: &Request, body: &[u8], meter: &mut pack::Meter) -> Result<Checked, String> {
    let pack_bytes = body.get(request.pack_start..).unwrap_or(&[]);
    if let Some(op) = &request.op {
        let done = upload::prepare(repo, op, pack_bytes, meter)?;
        return Ok(Checked { pack: None, verdicts: Vec::new(), job: 0, instructions: meter.instructions(), op: Some(done) });
    }
    let pack = match pack_bytes.is_empty() {
        true => None,
        false => Some(pack::read(pack_bytes, meter)?),
    };
    let stored_bytes = pack.as_ref().map_or(0, pack::Prepared::stored_bytes);
    let objects = pack::Objects(pack.as_ref());
    let mut work = |n: usize| meter.work(n, stored_bytes);
    let verdicts = {
        let mut walk = Walk::new(repo, objects);
        request
            .commands
            .iter()
            .map(|cmd| check_command(&mut walk, cmd, &mut work))
            .collect::<Result<Vec<_>, String>>()?
    };
    let job = match deploy_tip(repo, request, &verdicts) {
        Some(tip) => jobs::carried_bytes(repo, &tip, |oid| objects.get(oid), &mut work)?,
        None => 0,
    };
    Ok(Checked { pack, verdicts, job, instructions: meter.instructions(), op: None })
}

/// A push read and checked (`prepare`), to be charged and then applied
/// (`handle`): its pack's objects, each command's verdict, the bytes of
/// the deploy job it pays to carry, and the instructions the three took.
pub struct Checked {
    pack: Option<pack::Prepared>,
    verdicts: Vec<Result<(), String>>,
    job: u64,
    instructions: u64,
    /// An upload's request, read (upload.rs).
    op: Option<upload::Done>,
}

impl Checked {
    /// What reading and checking the push took, in instructions, its
    /// deploy job's measurement with them.
    pub fn instructions(&self) -> u64 {
        self.instructions
    }

    /// The most bytes of the deploy job the push pays to carry to the
    /// authority (`Cover::charge_job`): its deploy tip's
    /// (`jobs::carried_bytes`), or none.
    pub fn job(&self) -> u64 {
        self.job
    }
}

/// The commit a push moves the deploy branch to, if the repo has a deploy
/// config and the command passed its checks: the tip whose deploy job the
/// push pays to carry (`Cover::charge_job`), built when `handle` hands it
/// back, or with votes required once it is approved. A command `handle`
/// then finds out of date (`still_applies`) moves nothing, and is charged
/// all the same, as the rest of a push is.
fn deploy_tip(repo: &str, request: &Request, verdicts: &[Result<(), String>]) -> Option<Oid> {
    if !jobs::any_config(repo) {
        return None;
    }
    let branch = jobs::deploy_branch(repo)?;
    request
        .commands
        .iter()
        .zip(verdicts)
        .find(|(cmd, verdict)| cmd.refname == branch && verdict.is_ok())
        .and_then(|(cmd, _)| cmd.new)
}

/// The bytes a push is charged for and its repo's rent counts: what its
/// pack adds to the store, and never less than the request's own bytes.
pub fn billed_bytes(body: &[u8], checked: &Checked) -> u64 {
    let stored = checked.pack.as_ref().map_or(0, pack::Prepared::stored_bytes) + checked.op.as_ref().map_or(0, upload::Done::stored_bytes);
    (body.len() as u64).max(stored)
}

/// What reading a push's pack cost, in cycles (`Cover::charge`).
pub fn read_cycles(instructions: u64) -> u64 {
    instructions.saturating_mul(ic_git_types::git_side::CYCLES_PER_INSTRUCTION)
}

/// Handle an authenticated receive-pack request, already parsed by
/// `parse_request`, read and checked by `prepare`: store the pack's
/// objects and apply the commands that passed, if their refs have not
/// moved since (`still_applies`). Nothing here walks the repo but the look
/// for pull requests the push merged, which is bounded whatever the repo
/// holds (`pulls::pushed`): what this does is in proportion to what the
/// push stores and the refs it names.
pub fn handle(repo: &str, request: Request, checked: Checked) -> Outcome {
    let mut report = Vec::new();
    let mut deploy_commit = None;
    let commands = request.commands;
    let Checked { pack, verdicts, op, .. } = checked;
    if let Some(done) = op {
        return Outcome { report: upload::handle(done), deploy_commit: None };
    }
    if let Some(pack) = pack {
        pack.store();
    }

    // Hoisted out of the command loop: both are loop-invariant stable reads.
    let deploy_branch = jobs::deploy_branch(repo);
    let deploy_configured = jobs::any_config(repo);
    // With votes required the tip deploys once it is approved, when this
    // side follows the approval (jobs::follow_approvals); the authority
    // says it waits (it hears of the push). Until 2026-12 the tip's job
    // was built here and carried across only to be refused as awaiting
    // votes, on every push (an audit high).
    let gated = crate::site::gated(repo);
    // The refs this push moved, for the repo's open pull requests.
    let mut moved: Vec<String> = Vec::new();

    report.extend_from_slice(&pkt_line(b"unpack ok\n"));
    for (cmd, verdict) in commands.iter().zip(verdicts) {
        // A ref the store will not take is that command's refusal, not a
        // trap: by here the push is charged, and a trap would keep the
        // charge and tell the pusher nothing. (The store refuses a name
        // outside refs/, which `parse_command` has refused already, and
        // any write once this side is frozen for its move, which can
        // begin while the charge is awaited.)
        let applied = still_applies(repo, cmd, store::get_ref(repo, &cmd.refname)).and(verdict).and_then(|()| match cmd.new {
            Some(new) => store::set_ref(repo, &cmd.refname, new).map(|()| Some(new)),
            None => {
                store::delete_ref(repo, &cmd.refname);
                Ok(None)
            }
        });
        match applied {
            Ok(set) => {
                moved.push(cmd.refname.clone());
                if let Some(tip) = set {
                    upload::landed(repo, &[tip]);
                }
                // If this push moved the deploy branch and a deploy is
                // configured, hand the tip back for the caller to build
                // and install (first slice of m4), unless votes are
                // required.
                let on_deploy = deploy_branch.as_deref() == Some(cmd.refname.as_str());
                if set.is_some() && deploy_configured && on_deploy && !gated {
                    deploy_commit = set;
                }
                // A fast-forward of the deploy branch, which check_command
                // proved: a votes-gated site learns the new tip descends
                // from the old (site::pushed).
                if let (true, Some(old), Some(new)) = (on_deploy, cmd.old, set) {
                    crate::site::pushed(repo, &old, &new);
                }
                report.extend_from_slice(&pkt_line(format!("ok {}\n", cmd.refname).as_bytes()));
            }
            Err(e) => {
                report.extend_from_slice(&pkt_line(format!("ng {} {e}\n", cmd.refname).as_bytes()))
            }
        }
    }
    report.extend_from_slice(FLUSH_PKT);
    crate::pulls::pushed(repo, &moved, crate::clock::now_ns());
    Outcome { report, deploy_commit }
}

/// Read, check and apply a push nobody is charged for (tests).
#[cfg(any(test, feature = "testing"))]
pub fn apply(repo: &str, request: Request, body: &[u8]) -> Outcome {
    match prepare(repo, &request, body, &mut |_| Ok(())) {
        Ok(checked) => handle(repo, request, checked),
        Err((report, _)) => Outcome { report, deploy_commit: None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real signed push, end to end below HTTP: the request git sent is
    /// parsed, its certificate passes the key-bound check for the key it was
    /// signed with, and handling it ingests the pack and moves the ref to
    /// exactly the commit the certificate names.
    #[test]
    fn a_real_signed_push_is_checked_and_applied() {
        const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKX+WM3RHsIaqzeD1rg3zUF4Y9Py92QmWG7n+3f2051F";
        const T: u64 = 1_790_000_000;
        let hex_body: String = include_str!("../testdata/signed-push-request.hex")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        let body = hex::decode(hex_body.trim()).unwrap();
        signed_push::set_seed_once(&[5; 32]);
        store::create_repo("signed").unwrap();

        let request = parse_request(&body).unwrap();
        let cert = request.cert.as_ref().expect("a signed push carries a certificate");
        assert_eq!(request.commands.len(), 1);
        // The bound key passes; another key, another repo, or a late push do not.
        signed_push::check("signed", Some(KEY), Some(cert), true, T + 5).unwrap();
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
        let err = signed_push::check("signed", Some(other), Some(cert), true, T + 5).unwrap_err();
        assert!(err.contains("not by the key bound"), "{err}");
        assert!(signed_push::check("unsigned", Some(KEY), Some(cert), true, T + 5).is_err());
        assert!(signed_push::check("signed", Some(KEY), Some(cert), true, T + 601).is_err());

        let checked = prepare("signed", &request, &body, &mut |_| Ok(())).unwrap();
        assert!(checked.pack.is_some());
        assert_eq!(billed_bytes(&body, &checked), body.len() as u64, "a pack of whole objects stores less than it sends");
        let outcome = handle("signed", request, checked);
        let report = String::from_utf8_lossy(&outcome.report);
        assert!(report.contains("unpack ok") && report.contains("ok refs/heads/main"), "{report}");
        assert_eq!(
            store::get_ref("signed", "refs/heads/main").map(|o| store::oid_hex(&o)).as_deref(),
            Some("cef80612845a57d04f793619713e8b62234a8381")
        );
    }

    #[test]
    fn a_refusal_names_every_ref() {
        let mut body = Vec::new();
        for r in ["refs/heads/main", "refs/tags/v1"] {
            body.extend_from_slice(&pkt_line(format!("{ZERO_OID} cef80612845a57d04f793619713e8b62234a8381 {r}\n").as_bytes()));
        }
        body.extend_from_slice(FLUSH_PKT);
        let report = String::from_utf8(refuse(&parse_request(&body), "sign it\nplease")).unwrap();
        assert!(report.contains("unpack refused\n"));
        assert!(report.contains("ng refs/heads/main sign it please\n"));
        assert!(report.contains("ng refs/tags/v1 sign it please\n"));
        assert!(report.ends_with("0000"));
        // Unparseable: no ref to name, so the reason rides on the unpack line.
        let report = String::from_utf8(refuse(&Err("bad".into()), "x")).unwrap();
        assert_eq!(report, format!("{}0000", String::from_utf8(pkt_line(b"unpack x\n")).unwrap()));
    }

    /// An unsigned request still parses to its plain command list.
    #[test]
    fn an_unsigned_request_has_no_certificate() {
        let mut body = pkt_line(
            format!("{ZERO_OID} cef80612845a57d04f793619713e8b62234a8381 refs/heads/main\0 report-status\n").as_bytes(),
        );
        body.extend_from_slice(FLUSH_PKT);
        let r = parse_request(&body).unwrap();
        assert!(r.cert.is_none());
        assert_eq!(r.commands[0].refname, "refs/heads/main");
        assert_eq!(r.pack_start, body.len());
    }

    /// A command naming a ref outside refs/ is refused where the request
    /// is read, before anything is charged, signed or not; and a ref the
    /// store will not take is that command's `ng`, not a trap.
    #[test]
    fn a_ref_outside_refs_is_refused_before_the_charge() {
        const NEW: &str = "cef80612845a57d04f793619713e8b62234a8381";
        for name in ["HEAD", "main", "heads/main", "refsx/heads/main", " refs/heads/main"] {
            let mut body = pkt_line(format!("{ZERO_OID} {NEW} {name}\0 report-status\n").as_bytes());
            body.extend_from_slice(FLUSH_PKT);
            let request = parse_request(&body);
            let e = request.as_ref().err().unwrap_or_else(|| panic!("{name} parsed"));
            assert!(e.contains("under refs/"), "{e}");
            let report = String::from_utf8(refuse(&request, e)).unwrap();
            assert!(report.contains("unpack") && report.contains("under refs/"), "{report}");
        }
        // A name under refs/ that git refuses is refused as one outside it;
        // deleting one is not, so a ref kept before the rules can go.
        for bad in ["refs/heads/a..b", "refs/heads/x.lock", "refs/heads/a b"] {
            let line = format!("{ZERO_OID} {NEW} {bad}");
            let Err(e) = parse_command(&line) else { panic!("{bad} taken") };
            assert!(e.contains("not a ref name git takes"), "{bad}: {e}");
            assert!(parse_command(&format!("{NEW} {ZERO_OID} {bad}")).is_ok(), "deleting {bad}");
        }

        // One bad name among good ones refuses the push whole.
        let mut body = pkt_line(format!("{ZERO_OID} {NEW} refs/heads/main\0 report-status\n").as_bytes());
        body.extend_from_slice(&pkt_line(format!("{ZERO_OID} {NEW} HEAD\n").as_bytes()));
        body.extend_from_slice(FLUSH_PKT);
        assert!(parse_request(&body).is_err());

        // The backstop: a command the store refuses is reported, and the
        // ones beside it are applied.
        store::create_repo("ref-outside").unwrap();
        let tip = store::commit_file_for_tests("ref-outside", "f", b"1", None);
        let branch = store::head_target("ref-outside").unwrap();
        let commands = vec![
            Command { old: None, new: Some(tip), refname: "HEAD".into() },
            Command { old: None, new: Some(tip), refname: "refs/tags/v1".into() },
        ];
        let out = apply("ref-outside", Request { commands, cert: None, pack_start: 0, op: None }, &[]);
        let report = String::from_utf8(out.report).unwrap();
        assert!(report.contains("ng HEAD \"HEAD\" is not a ref name git takes: a ref is kept under refs/"), "{report}");
        assert!(report.contains("ok refs/tags/v1"), "{report}");
        assert_eq!(store::get_ref("ref-outside", "refs/tags/v1"), Some(tip));
        assert_eq!(store::get_ref("ref-outside", &branch), Some(tip), "the branch is where it was");
        assert_eq!(store::get_ref("ref-outside", "HEAD"), None);
    }

    /// A push to the deploy branch of a repo that requires votes hands
    /// back no job: its tip deploys once it is approved, when the git side
    /// follows the approval (jobs::follow_approvals), and until 2026-12
    /// the tip's job was built and carried to the authority on every push
    /// only to be refused there as awaiting votes (an audit high). A repo
    /// that requires none hands its tip back as before.
    #[test]
    fn a_push_to_a_gated_deploy_branch_hands_back_no_job() {
        use ic_git_types::deploy::DeployConfig;
        use ic_git_types::git_side::DeployConfigs;
        let repo = "gated-push";
        store::create_repo(repo).unwrap();
        let wasm = DeployConfig { target: "aaaaa-aa".into(), source_path: "app.wasm".into(), mode: Default::default() };
        assert!(crate::mirror::set_deploy_configs(repo, 1, DeployConfigs { wasm: Some(wasm), evm: None }));
        let branch = store::head_target(repo).unwrap();
        let c1 = store::commit_file_for_tests(repo, "app.wasm", b"1", None);
        let c2 = store::commit_file_for_tests(repo, "app.wasm", b"2", Some(c1));
        let c3 = store::commit_file_for_tests(repo, "app.wasm", b"3", Some(c2));
        store::set_ref(repo, &branch, c1).unwrap();
        let push = |old: Oid, new: Oid| {
            let commands = vec![Command { old: Some(old), new: Some(new), refname: branch.clone() }];
            apply(repo, Request { commands, cert: None, pack_start: 0, op: None }, &[]).deploy_commit
        };
        assert_eq!(push(c1, c2), Some(c2), "no votes required: the tip deploys");
        assert!(crate::mirror::set_approved(repo, 1, Some(Vec::new())));
        assert_eq!(push(c2, c3), None, "votes required: nothing until it is approved");
        assert_eq!(store::get_ref(repo, &branch), Some(c3));
    }

    /// A push that moves the deploy branch has its deploy job measured as
    /// part of its read (`prepare`): the commit and the trees the
    /// measurement inflates are work its meter counts, and its check may
    /// refuse, as the rest of the read is, so the push is charged for
    /// them or refused before them. Until 2026-12 the measurement ran
    /// after the read, unmetered: a commit of a megabyte of message, or a
    /// deep path of large trees, was inflated again for each leg with
    /// nothing to stop it short of the message's limit, which rolled the
    /// push back uncharged.
    #[test]
    fn a_push_s_deploy_job_is_measured_under_its_meter() {
        use ic_git_types::deploy::DeployConfig;
        use ic_git_types::git_side::DeployConfigs;
        const MESSAGE: usize = 1 << 20;
        let read = |repo: &str, configured: bool, check: &mut dyn FnMut(pack::Progress) -> Result<(), String>| {
            store::create_repo(repo).unwrap();
            if configured {
                let wasm = DeployConfig { target: "aaaaa-aa".into(), source_path: "app.wasm".into(), mode: Default::default() };
                assert!(crate::mirror::set_deploy_configs(repo, 1, DeployConfigs { wasm: Some(wasm), evm: None }));
            }
            let branch = store::head_target(repo).unwrap();
            let c1 = store::commit_file_for_tests(repo, "app.wasm", b"1", None);
            let tree = String::from_utf8(store::get_object_stored(&c1).unwrap().content()[5..45].to_vec()).unwrap();
            let body = format!("tree {tree}\nparent {}\n\n{}\n", store::oid_hex(&c1), "m".repeat(MESSAGE));
            let c2 = store::put_object(ObjectType::Commit, body.as_bytes());
            let commands = vec![Command { old: Some(c1), new: Some(c2), refname: branch }];
            prepare(repo, &Request { commands, cert: None, pack_start: 0, op: None }, &[], check)
                .map(|checked| checked.instructions())
                .map_err(|(report, _)| String::from_utf8_lossy(&report).into_owned())
        };
        let plain = read("unmeasured-push", false, &mut |_| Ok(())).unwrap();
        let measured = read("measured-push", true, &mut |_| Ok(())).unwrap();
        assert!(measured >= plain + MESSAGE as u64, "{measured} instructions measured, {plain} without");
        let mut short = |p: pack::Progress| match p.instructions > plain + 4096 {
            true => Err("the balance covers no more".to_string()),
            false => Ok(()),
        };
        let report = read("refused-measure", true, &mut short).unwrap_err();
        assert!(report.contains("unpack the balance covers no more"), "{report}");
    }

    /// The deploy branch moves forward only, by any push: a delete of it
    /// is refused, so a delete and a create, in one push or in two,
    /// cannot put other history on it. Another branch is deleted and
    /// made again freely.
    #[test]
    fn the_deploy_branch_is_not_rewritten_by_a_delete_and_a_create() {
        store::create_repo("ff-rule").unwrap();
        let branch = store::head_target("ff-rule").unwrap();
        let c1 = store::commit_file_for_tests("ff-rule", "f", b"1", None);
        let c2 = store::commit_file_for_tests("ff-rule", "f", b"2", Some(c1));
        // History that does not contain the tip.
        let other = {
            let tree = store::put_object(ObjectType::Tree, b"");
            store::put_object(ObjectType::Commit, format!("tree {}\n\nunrelated\n", store::oid_hex(&tree)).as_bytes())
        };
        let cmd = |old: Option<Oid>, new: Option<Oid>, name: &str| Command { old, new, refname: name.into() };
        let push = |commands: Vec<Command>| {
            String::from_utf8(apply("ff-rule", Request { commands, cert: None, pack_start: 0, op: None }, &[]).report).unwrap()
        };
        // The rule itself.
        let report = push(vec![cmd(Some(c2), Some(other), &branch)]);
        assert!(report.contains(&format!("ng {branch} non-fast-forward")), "{report}");
        // Around it, in one push: the delete is refused, and so the
        // create, which finds the ref where it was.
        let report = push(vec![cmd(Some(c2), None, &branch), cmd(None, Some(other), &branch)]);
        assert!(report.contains(&format!("ng {branch} the deploy branch is not deleted")), "{report}");
        assert!(report.contains(&format!("ng {branch} ref changed since advertisement")), "{report}");
        assert_eq!(store::get_ref("ff-rule", &branch), Some(c2));
        // And in two.
        let report = push(vec![cmd(Some(c2), None, &branch)]);
        assert!(report.contains("the deploy branch is not deleted"), "{report}");
        assert_eq!(store::get_ref("ff-rule", &branch), Some(c2));
        // Forward still goes.
        let c3 = store::put_object(
            ObjectType::Commit,
            format!("tree {}\nparent {}\n\n3\n", store::oid_hex(&store::put_object(ObjectType::Tree, b"")), store::oid_hex(&c2)).as_bytes(),
        );
        assert!(push(vec![cmd(Some(c2), Some(c3), &branch)]).contains(&format!("ok {branch}")));
        // Another branch is rewritten that way, as before.
        let side = "refs/heads/side";
        assert!(push(vec![cmd(None, Some(c1), side)]).contains("ok refs/heads/side"));
        let report = push(vec![cmd(Some(c1), None, side), cmd(None, Some(other), side)]);
        assert_eq!(report.matches("ok refs/heads/side").count(), 2, "{report}");
        assert_eq!(store::get_ref("ff-rule", side), Some(other));
    }

    /// A fast-forward is git's: a commit that names the tip in a parent
    /// line out of its place (after the author, where git reads no
    /// parent) does not build on the tip, and the branch is not moved to
    /// it. Until 2026-12 the check read every parent line in the header,
    /// so such a commit, whose history to git is an older commit's, moved
    /// the deploy branch back past the tip as a fast-forward.
    #[test]
    fn a_parent_out_of_its_place_is_no_fast_forward() {
        store::create_repo("late-parent").unwrap();
        let branch = store::head_target("late-parent").unwrap();
        let c1 = store::commit_file_for_tests("late-parent", "f", b"1", None);
        let c2 = store::commit_file_for_tests("late-parent", "f", b"2", Some(c1));
        let tree = store::put_object(ObjectType::Tree, b"");
        let (t, p1, p2) = (store::oid_hex(&tree), store::oid_hex(&c1), store::oid_hex(&c2));
        let forged = store::put_object(ObjectType::Commit, format!("tree {t}\nparent {p1}\nauthor a <a@a> 0 +0000\nparent {p2}\n\nback\n").as_bytes());
        let commands = vec![Command { old: Some(c2), new: Some(forged), refname: branch.clone() }];
        let report = String::from_utf8(apply("late-parent", Request { commands, cert: None, pack_start: 0, op: None }, &[]).report).unwrap();
        assert!(report.contains(&format!("ng {branch}")), "{report}");
        assert_eq!(store::get_ref("late-parent", &branch), Some(c2));
    }

    /// A push's commands share what they have walked: the history the
    /// refs reach is read once, a command builds on what an earlier one
    /// of the same push brought, and an object that is not there is still
    /// found missing. The fast-forward checks share a number of commits
    /// they may load, and a command past it is refused for that, not let
    /// through.
    #[test]
    fn the_commands_of_a_push_share_one_walk() {
        store::create_repo("one-walk").unwrap();
        let branch = store::head_target("one-walk").unwrap();
        let tree = store::put_object(ObjectType::Tree, b"");
        let commit = |tag: &str, tree: &Oid, parent: Option<&Oid>| {
            let parent = parent.map_or(String::new(), |p| format!("parent {}\n", store::oid_hex(p)));
            store::put_object(ObjectType::Commit, format!("tree {}\n{parent}\none-walk {tag}\n", store::oid_hex(tree)).as_bytes())
        };
        let mut line = vec![commit("0", &tree, None)];
        for i in 1..12 {
            line.push(commit(&i.to_string(), &tree, line.last()));
        }
        store::set_ref("one-walk", &branch, line[5]).unwrap();
        let cmd = |old: Option<Oid>, new: Oid, name: &str| Command { old, new: Some(new), refname: name.into() };

        let mut free = |_: usize| Ok::<(), String>(());
        let mut walk = Walk::new("one-walk", pack::Objects::STORE);
        assert!(walk.known.is_none(), "nothing is read before a command needs it");
        // A fast-forward, and a second ref on top of what the first brought.
        check_command(&mut walk, &cmd(Some(line[5]), line[8], &branch), &mut free).unwrap().unwrap();
        let known = walk.known.clone().unwrap();
        assert!(line[..=8].iter().all(|c| known.contains_key(c)) && !known.contains_key(&line[9]));
        check_command(&mut walk, &cmd(None, line[11], "refs/heads/next"), &mut free).unwrap().unwrap();
        assert!(walk.known.as_ref().unwrap().contains_key(&line[11]));
        // A commit whose tree the store does not hold is missing objects,
        // whatever is known beside it, and adds nothing to what is known.
        let absent = Oid::try_from([7u8; 20].as_slice()).unwrap();
        let broken = commit("broken", &absent, Some(&line[11]));
        let e = check_command(&mut walk, &cmd(None, broken, "refs/heads/broken"), &mut free).unwrap().unwrap_err();
        assert!(e.contains("missing objects"), "{e}");
        assert!(!walk.known.as_ref().unwrap().contains_key(&broken));

        // The fast-forward checks: the tip a push builds on is met first,
        // so it costs the commits the push adds.
        let before = walk.ancestry;
        assert_eq!(walk.is_ancestor(&line[8], &line[11], &mut free), Ok(Some(true)));
        assert_eq!(before - walk.ancestry, 3);
        // One that is none walks to the root, and the next finds nothing
        // left to walk with.
        let other = commit("other", &tree, None);
        walk.ancestry = 12;
        assert_eq!(walk.is_ancestor(&other, &line[11], &mut free), Ok(Some(false)));
        assert_eq!(walk.ancestry, 0);
        // (The branch as the first command leaves it: a command is checked
        // against what the ones before it in the push do.)
        let e = check_command(&mut walk, &cmd(Some(line[8]), line[11], &branch), &mut free).unwrap().unwrap_err();
        assert!(e.contains("not found to be a fast-forward within"), "{e}");
        assert_eq!(walk.is_ancestor(&line[11], &line[11], &mut free), Ok(Some(true)), "the tip itself costs nothing");
    }

    /// A push's checks are work it is charged for, with its read: a push
    /// of a new ref at a repo's tip walks the repo's history, metered, and
    /// one stopped part way is refused whole, with what it took.
    #[test]
    fn a_push_s_checks_are_metered_with_its_read() {
        store::create_repo("metered").unwrap();
        let branch = store::head_target("metered").unwrap();
        let tree = store::put_object(ObjectType::Tree, b"");
        let (mut tip, mut history) = (None::<Oid>, 0u64);
        for i in 0..300 {
            let parent = tip.map_or(String::new(), |p| format!("parent {}\n", store::oid_hex(&p)));
            let commit = format!("tree {}\n{parent}\nmetered {i} {}\n", store::oid_hex(&tree), "x".repeat(200));
            history += commit.len() as u64;
            tip = Some(store::put_object(ObjectType::Commit, commit.as_bytes()));
        }
        let tip = tip.unwrap();
        store::set_ref("metered", &branch, tip).unwrap();
        let mut body = pkt_line(format!("{ZERO_OID} {} refs/heads/copy\0 report-status\n", store::oid_hex(&tip)).as_bytes());
        body.extend_from_slice(FLUSH_PKT);
        let request = parse_request(&body).unwrap();
        let checked = prepare("metered", &request, &body, &mut |_| Ok(())).unwrap();
        assert!(checked.instructions() >= history, "{} of {history}", checked.instructions());
        let (report, spent) = prepare("metered", &request, &body, &mut |p| match p.instructions > history / 2 {
            true => Err("enough".into()),
            false => Ok(()),
        })
        .err()
        .unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("unpack enough") && report.contains("ng refs/heads/copy"), "{report}");
        assert!(spent > history / 2 && spent < history, "{spent}");
        let outcome = handle("metered", request, checked);
        assert!(String::from_utf8_lossy(&outcome.report).contains("ok refs/heads/copy"));
    }

    /// A command's verdict, reached before the push is charged, is applied
    /// only while its ref holds what it did: another push may move it
    /// while the authority answers.
    #[test]
    fn a_verdict_holds_only_while_its_ref_has_not_moved() {
        store::create_repo("moved").unwrap();
        let branch = store::head_target("moved").unwrap();
        let tree = store::put_object(ObjectType::Tree, b"");
        let commit = |n: &str, parent: &Oid| {
            store::put_object(ObjectType::Commit, format!("tree {}\nparent {}\n\n{n}\n", store::oid_hex(&tree), store::oid_hex(parent)).as_bytes())
        };
        let root = store::put_object(ObjectType::Commit, format!("tree {}\n\nroot\n", store::oid_hex(&tree)).as_bytes());
        let (ours, theirs) = (commit("ours", &root), commit("theirs", &root));
        store::set_ref("moved", &branch, root).unwrap();
        let mut body = pkt_line(format!("{} {} {branch}\0 report-status\n", store::oid_hex(&root), store::oid_hex(&ours)).as_bytes());
        body.extend_from_slice(FLUSH_PKT);
        let request = parse_request(&body).unwrap();
        let checked = prepare("moved", &request, &body, &mut |_| Ok(())).unwrap();
        store::set_ref("moved", &branch, theirs).unwrap();
        let report = String::from_utf8(handle("moved", request, checked).report).unwrap();
        assert!(report.contains(&format!("ng {branch} ref changed since advertisement")), "{report}");
        assert_eq!(store::get_ref("moved", &branch), Some(theirs));
    }

    /// A repo with a submodule is pushed and fetched as git does it: the
    /// submodule's entry names a commit of another repo, which is not
    /// asked for in the push and not sent in a fetch, whether or not the
    /// store holds it for some other repo. Everything else the tree
    /// names is still asked for.
    #[test]
    fn a_repo_with_a_submodule_is_pushed_without_the_submodules_commit() {
        store::create_repo("super").unwrap();
        let tree_of = |entries: &[(&str, &str, &Oid)]| {
            let mut t = Vec::new();
            for (mode, name, oid) in entries {
                t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
                t.extend_from_slice(oid.as_slice());
            }
            store::put_object(ObjectType::Tree, &t)
        };
        let commit_of = |tree: &Oid| store::put_object(ObjectType::Commit, format!("tree {}\n\nsuper\n", store::oid_hex(tree)).as_bytes());
        let cmd = |new: Oid, name: &str| Command { old: None, new: Some(new), refname: name.into() };
        let modules = store::put_object(ObjectType::Blob, b"[submodule \"lib\"]\n\tpath = vendor/lib\n\turl = https://example.org/lib.git\n");
        // A commit the store has never seen, in a directory and at the root.
        let elsewhere = Oid::try_from([0x5b; 20].as_slice()).unwrap();
        let vendor = tree_of(&[("160000", "lib", &elsewhere)]);
        let root = tree_of(&[("100644", ".gitmodules", &modules), ("160000", "top", &elsewhere), ("40000", "vendor", &vendor)]);
        let tip = commit_of(&root);
        check_command(&mut Walk::new("super", pack::Objects::STORE), &cmd(tip, "refs/heads/main"), &mut |_| Ok(())).unwrap().unwrap();
        let packed: Vec<Oid> = pack::closure(&[tip], &[]).unwrap().into_iter().map(|(oid, _)| oid).collect();
        assert_eq!(BTreeSet::from_iter(packed), BTreeSet::from([tip, root, vendor, modules]));

        // The submodule's repo on the same canister: its commit is in the
        // store, and is still no part of this repo's pack.
        store::create_repo("lib").unwrap();
        let theirs = store::commit_file_for_tests("lib", "lib.rs", b"pub fn f() {}", None);
        let root = tree_of(&[("160000", "lib", &theirs)]);
        let tip = commit_of(&root);
        check_command(&mut Walk::new("super", pack::Objects::STORE), &cmd(tip, "refs/heads/pinned"), &mut |_| Ok(())).unwrap().unwrap();
        let packed: Vec<Oid> = pack::closure(&[tip], &[]).unwrap().into_iter().map(|(oid, _)| oid).collect();
        assert_eq!(BTreeSet::from_iter(packed), BTreeSet::from([tip, root]));

        // What is no submodule is asked for as before: a file, a
        // directory, and an entry whose mode only looks like one.
        for mode in ["100644", "40000", "0160000", "16000"] {
            let root = tree_of(&[(mode, "x", &elsewhere), ("160000", "lib", &elsewhere)]);
            let e = check_command(&mut Walk::new("super", pack::Objects::STORE), &cmd(commit_of(&root), "refs/heads/broken"), &mut |_| Ok(())).unwrap().unwrap_err();
            assert!(e.contains("missing objects"), "{mode}: {e}");
        }
    }

    #[test]
    fn branch_tip_must_be_commit() {
        store::create_repo("tip-check").unwrap();
        let blob = store::put_object(ObjectType::Blob, b"not a commit");
        let cmd = Command {
            old: None,
            new: Some(blob),
            refname: "refs/heads/main".to_string(),
        };
        let err = check_command(&mut Walk::new("tip-check", pack::Objects::STORE), &cmd, &mut |_| Ok(())).unwrap().unwrap_err();
        assert!(err.contains("must be a commit"), "{err}");

        // Non-branch refs may point at any object type.
        let cmd = Command {
            refname: "refs/tags/raw".to_string(),
            ..cmd
        };
        assert!(check_command(&mut Walk::new("tip-check", pack::Objects::STORE), &cmd, &mut |_| Ok(())).unwrap().is_ok());

        // A tip an earlier command of the push walked is known by the
        // type it was read as: the branch after the tag is refused with
        // no second read of the blob.
        let mut walk = Walk::new("tip-check", pack::Objects::STORE);
        assert!(check_command(&mut walk, &cmd, &mut |_| Ok(())).unwrap().is_ok());
        let cmd = Command { refname: "refs/heads/other".to_string(), ..cmd };
        let before = store::loaded_for_tests();
        let err = check_command(&mut walk, &cmd, &mut |_| Ok(())).unwrap().unwrap_err();
        assert!(err.contains("must be a commit, not a blob"), "{err}");
        assert_eq!(store::loaded_for_tests(), before);
    }

    /// Bytes that do not deflate, as hex: text a commit's message may be.
    fn noise_hex(n: usize) -> String {
        use sha1::{Digest, Sha1};
        let mut block: [u8; 20] = Sha1::digest(b"noise").into();
        let mut out = String::with_capacity(n + 40);
        while out.len() < n {
            out.push_str(&hex::encode(block));
            block = Sha1::digest(block).into();
        }
        out.truncate(n);
        out
    }

    /// A push of `n` new branches at `tip`.
    fn branches_at(tip: &Oid, n: usize) -> Vec<u8> {
        let mut body = Vec::new();
        for i in 0..n {
            let caps = if i == 0 { "\0 report-status" } else { "" };
            body.extend_from_slice(&pkt_line(format!("{ZERO_OID} {} refs/heads/b{i:05}{caps}\n", store::oid_hex(tip)).as_bytes()));
        }
        body.extend_from_slice(FLUSH_PKT);
        body
    }

    /// Every command of a push reaches the meter, before anything is read
    /// for it, and a tip is read once however many commands name it: many
    /// new branches at one large commit the repo holds read its value
    /// once, where each used to read it whole, unseen by the meter (an
    /// audit high, 2026-12). A check that says no part way refuses the
    /// push there.
    #[test]
    fn every_command_is_metered_and_a_tip_is_read_once() {
        store::create_repo("many-refs").unwrap();
        let tree = store::put_object(ObjectType::Tree, b"");
        let big = store::put_object(ObjectType::Commit, format!("tree {}\n\n{}", store::oid_hex(&tree), noise_hex(1 << 20)).as_bytes());
        let stored = store::get_object_stored(&big).unwrap().zlib().len() as u64;
        assert!(stored > 400_000, "{stored}");
        store::set_ref("many-refs", &store::head_target("many-refs").unwrap(), big).unwrap();

        let run = |n: usize| {
            let body = branches_at(&big, n);
            let request = parse_request(&body).unwrap();
            let mut calls = 0u64;
            let before = store::loaded_for_tests();
            let checked = prepare("many-refs", &request, &body, &mut |_| {
                calls += 1;
                Ok(())
            })
            .ok()
            .unwrap();
            assert!(checked.verdicts.iter().all(Result::is_ok));
            (calls, store::loaded_for_tests() - before)
        };
        let (calls_1, loaded_1) = run(1);
        let (calls_n, loaded_n) = run(400);
        // The commit and its tree are read by the walks of the first
        // command; the 399 after it read nothing, and each asks the meter.
        assert!(loaded_1 >= stored && loaded_1 < 2 * stored, "{loaded_1} of {stored}");
        assert_eq!(loaded_n, loaded_1, "a tip is read once a push");
        assert!(calls_n >= calls_1 + 399, "{calls_n} calls for 400 commands, {calls_1} for one");

        // Stopped at the hundredth command: a refusal, of the whole push.
        let body = branches_at(&big, 400);
        let request = parse_request(&body).unwrap();
        let mut calls = 0u64;
        let (report, _) = prepare("many-refs", &request, &body, &mut |_| {
            calls += 1;
            match calls > calls_1 + 99 {
                true => Err("enough".into()),
                false => Ok(()),
            }
        })
        .err()
        .unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("unpack enough") && report.contains("ng refs/heads/b00399 unpacker error"), "{}", &report[..80]);
    }

    /// A push carries at most `MAX_COMMANDS` commands, said where the
    /// request is read, before its pack is read or a ref looked at,
    /// signed or not: it is refused as an unparseable request is, and
    /// charged for its bytes as one is.
    #[test]
    fn a_push_of_too_many_refs_is_refused_where_it_is_read() {
        let tip = Oid::try_from([0x5b; 20].as_slice()).unwrap();
        assert_eq!(parse_request(&branches_at(&tip, MAX_COMMANDS)).unwrap().commands.len(), MAX_COMMANDS);
        let request = parse_request(&branches_at(&tip, MAX_COMMANDS + 1));
        let e = request.as_ref().err().expect("one too many").clone();
        assert!(e.contains(&format!("the most one push sets or deletes is {MAX_COMMANDS}")), "{e}");
        // With no command to name, the reason is the unpack line git shows.
        let report = String::from_utf8(refuse(&request, &e)).unwrap();
        assert!(report.contains("unpack a push of 501 refs"), "{report}");
        // Deletes count as any command does.
        let mut body = Vec::new();
        for i in 0..=MAX_COMMANDS {
            body.extend_from_slice(&pkt_line(format!("{} {ZERO_OID} refs/heads/d{i}\n", store::oid_hex(&tip)).as_bytes()));
        }
        body.extend_from_slice(FLUSH_PKT);
        assert!(parse_request(&body).is_err());
        // A certificate's commands are held to the same number.
        let mut body = pkt_line(b"push-cert\0 report-status\n");
        for l in ["certificate version 0.1\n", "pusher k 1 +0000\n", "pushee x\n", "nonce n\n", "\n"] {
            body.extend_from_slice(&pkt_line(l.as_bytes()));
        }
        let signed = |n: usize| {
            let mut body = body.clone();
            for i in 0..n {
                body.extend_from_slice(&pkt_line(format!("{ZERO_OID} {} refs/heads/s{i}\n", store::oid_hex(&tip)).as_bytes()));
            }
            for l in ["-----BEGIN SSH SIGNATURE-----\n", "-----END SSH SIGNATURE-----\n", "push-cert-end\n"] {
                body.extend_from_slice(&pkt_line(l.as_bytes()));
            }
            body.extend_from_slice(FLUSH_PKT);
            parse_request(&body)
        };
        assert_eq!(signed(MAX_COMMANDS).unwrap_or_else(|e| panic!("as many as a push may carry: {e}")).commands.len(), MAX_COMMANDS);
        let e = signed(MAX_COMMANDS + 1).err().expect("one too many, signed");
        assert!(e.contains("the most one push sets or deletes"), "{e}");
    }
}
