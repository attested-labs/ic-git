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
use crate::pack;
use crate::signed_push::{self, PushCert};
use crate::smart_http::{parse_pkt_lines, pkt_line, FLUSH_PKT, ZERO_OID};
use crate::store::{self, ObjectType, Oid};
use crate::upload;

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
    /// What the walks that found nothing missing visited, in their
    /// order: whole once the push's pack is stored, and marked then
    /// (`handle`, pack::show_whole).
    whole: Vec<(Oid, ObjectType)>,
    /// What is left of `ANCESTRY_WALK`.
    ancestry: usize,
    /// The refs as the push's commands checked so far would leave them:
    /// a command is checked against what the ones before it do (a delete
    /// and a create of one ref, in one push).
    refs: std::collections::BTreeMap<String, Option<Oid>>,
}

impl<'a> Walk<'a> {
    fn new(repo: &'a str, objects: pack::Objects<'a>) -> Self {
        Walk { repo, objects, known: None, whole: Vec::new(), ancestry: ANCESTRY_WALK, refs: Default::default() }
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
            self.known = Some(pack::history_in(&tips, work)?);
        }
        let known = self.known.as_mut().expect("read above");
        Ok(pack::connected_in(self.objects, new, known, work)?.map(|visited| self.whole.extend(visited)))
    }

    /// Is `old` an ancestor of `new`? Parents only, nearest first, so the
    /// tip a fast-forward builds on is met within the commits it adds;
    /// non-commit objects end their branch of the walk. `None` when the
    /// push's walks ran out before it was found; `Err` when `work` stops
    /// it.
    fn is_ancestor(&mut self, old: &Oid, new: &Oid, work: &mut store::Work) -> Result<Option<bool>, String> {
        let objects = self.objects;
        let mut walk = crate::graph::Ancestors::of([*new], false, move |oid: &Oid| objects.get(oid));
        while let Some(oid) = walk.next() {
            if oid == *old {
                return Ok(Some(true));
            }
            if self.ancestry == 0 {
                return Ok(None);
            }
            self.ancestry -= 1;
            work(0)?;
            // A commit's parents are read off its first lines and no
            // other type is inflated at all; the value's bytes are work
            // whatever its type, since it is read whole.
            if let Some((_, bytes)) = walk.read_metered(&oid, work)? {
                work(bytes)?;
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
/// ref has not moved since (`still_applies`) and nothing was erased
/// since (`store::erasures`, which `handle` asks): what it found in the
/// store is there still.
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
        // A stored tree the tip would rest on that is not in git's form
        // is there, and is said to be what it is (pack::unformed).
        return Ok(Err(match e.starts_with("tree ") {
            true => e,
            false => format!("missing objects: {e}"),
        }));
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
        return Ok(Checked { pack: None, verdicts: Vec::new(), whole: Vec::new(), job: 0, instructions: meter.instructions(), op: Some(done), erasures: store::erasures() });
    }
    let pack = match pack_bytes.is_empty() {
        true => None,
        false => Some(pack::read(pack_bytes, meter)?),
    };
    let stored_bytes = pack.as_ref().map_or(0, pack::Prepared::stored_bytes);
    let objects = pack::Objects(pack.as_ref());
    let mut work = |n: usize| meter.work(n, stored_bytes);
    let (verdicts, whole) = {
        let mut walk = Walk::new(repo, objects);
        let verdicts = request
            .commands
            .iter()
            .map(|cmd| check_command(&mut walk, cmd, &mut work))
            .collect::<Result<Vec<_>, String>>()?;
        (verdicts, walk.whole)
    };
    let job = match deploy_tip(repo, request, &verdicts) {
        Some(tip) => jobs::carried_bytes(repo, &tip, |oid| objects.get(oid), &mut work)?,
        None => 0,
    };
    Ok(Checked { pack, verdicts, whole, job, instructions: meter.instructions(), op: None, erasures: store::erasures() })
}

/// A push read and checked (`prepare`), to be charged and then applied
/// (`handle`): its pack's objects, each command's verdict, the bytes of
/// the deploy job it pays to carry, and the instructions the three took.
pub struct Checked {
    pack: Option<pack::Prepared>,
    verdicts: Vec<Result<(), String>>,
    /// What the commands' connectivity walks visited, of those that
    /// found nothing missing: objects of the pack and of the store that
    /// are whole in the store once the pack is there, whatever becomes
    /// of the commands (`Walk::whole`).
    whole: Vec<(Oid, ObjectType)>,
    job: u64,
    instructions: u64,
    /// An upload's request, read (upload.rs).
    op: Option<upload::Done>,
    /// `store::erasures` when the push was checked.
    erasures: u64,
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
/// push stores and the refs it names. What the push's checks walked is
/// marked whole in the store once the pack is there
/// (pack::show_whole), a write an object, bounded by the message's
/// instructions and not charged for.
pub fn handle(repo: &str, request: Request, checked: Checked) -> Outcome {
    // Objects were erased while the push's charge was awaited, by a
    // history replaced (reset.rs) or a sweep (sweep.rs): what its checks
    // found whole may rest on one of them, and nothing of it is stored
    // or applied. It is charged, as a push
    // out of date is.
    if checked.erasures != store::erasures() {
        return Outcome { report: refuse(&Ok(request), "objects were erased from this canister while the push waited: push again"), deploy_commit: None };
    }
    let mut report = Vec::new();
    let mut deploy_commit = None;
    let commands = request.commands;
    let Checked { pack, verdicts, whole, op, .. } = checked;
    if let Some(done) = op {
        return Outcome { report: upload::handle(done), deploy_commit: None };
    }
    if let Some(pack) = pack {
        pack.store();
    }
    // What the checks walked is in the store now, the pack's objects
    // with the rest, and is marked whole there, as far as the message
    // has room for: the next push's walk stops at each. Only after the
    // store: a push that is read and never applied marks nothing.
    pack::show_whole(&whole);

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
    use std::collections::{BTreeMap, BTreeSet};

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
    /// of a new ref at a repo's tip walks the history no walk has read
    /// before, metered, and one stopped part way is refused whole, with
    /// what it took. The next push walks none of it again.
    #[test]
    fn a_push_s_checks_are_metered_with_its_read() {
        store::create_repo("metered").unwrap();
        let branch = store::head_target("metered").unwrap();
        let tree = store::put_object(ObjectType::Tree, b"");
        // 300 more commits on `tip`: the new tip, and what a walk of them
        // reads, which is each one's stored value, whole, and of its
        // content the first lines alone.
        let grow = |mut tip: Option<Oid>, from: u32| {
            let mut history = 0u64;
            for i in from..from + 300 {
                let parent = tip.map_or(String::new(), |p| format!("parent {}\n", store::oid_hex(&p)));
                let commit = format!("tree {}\n{parent}\nmetered {i} {}\n", store::oid_hex(&tree), "x".repeat(200));
                tip = Some(store::put_object(ObjectType::Commit, commit.as_bytes()));
                history += store::get_object_stored(&tip.unwrap()).unwrap().zlib().len() as u64;
            }
            (tip.unwrap(), history)
        };
        let copy_of = |tip: &Oid, name: &str| {
            let mut body = pkt_line(format!("{ZERO_OID} {} refs/heads/{name}\0 report-status\n", store::oid_hex(tip)).as_bytes());
            body.extend_from_slice(FLUSH_PKT);
            body
        };
        let (tip, history) = grow(None, 0);
        store::set_ref("metered", &branch, tip).unwrap();
        let body = copy_of(&tip, "copy");
        let request = parse_request(&body).unwrap();
        let checked = prepare("metered", &request, &body, &mut |_| Ok(())).unwrap();
        assert!(checked.instructions() >= history, "{} of {history}", checked.instructions());
        // The same push again: the walk ends at the tip, which the first
        // marked, and reads none of the history.
        let again = prepare("metered", &request, &body, &mut |_| Ok(())).unwrap();
        assert!(again.instructions() < history / 50, "{} of {history}", again.instructions());

        // The branch grown by as many again: a walk of what it gained,
        // stopped part way.
        let (tip, gained) = grow(Some(tip), 300);
        store::set_ref("metered", &branch, tip).unwrap();
        let body = copy_of(&tip, "copy");
        let request = parse_request(&body).unwrap();
        let (report, spent) = prepare("metered", &request, &body, &mut |p| match p.instructions > gained / 2 {
            true => Err("enough".into()),
            false => Ok(()),
        })
        .err()
        .unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("unpack enough") && report.contains("ng refs/heads/copy"), "{report}");
        assert!(spent > gained / 2 && spent < gained, "{spent}");
        // What it read stays marked: tried again, the walk ends there.
        let checked = prepare("metered", &request, &body, &mut |_| Ok(())).unwrap();
        assert!(checked.instructions() < gained / 50, "{} of {gained}", checked.instructions());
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

        // What is no submodule is asked for as before: a file and a
        // directory.
        for mode in ["100644", "40000"] {
            let root = tree_of(&[("160000", "lib", &elsewhere), (mode, "x", &elsewhere)]);
            let e = check_command(&mut Walk::new("super", pack::Objects::STORE), &cmd(commit_of(&root), "refs/heads/broken"), &mut |_| Ok(())).unwrap().unwrap_err();
            assert!(e.contains("missing objects"), "{mode}: {e}");
        }
        // An entry whose mode only looks like a submodule's is in no tree
        // git writes, and a tip does not come to rest on one: until
        // 2026-12 a stored tree was followed as it was, and this one's
        // entry asked for as a file.
        for mode in ["0160000", "16000"] {
            let root = tree_of(&[("160000", "lib", &elsewhere), (mode, "x", &elsewhere)]);
            let e = check_command(&mut Walk::new("super", pack::Objects::STORE), &cmd(commit_of(&root), "refs/heads/broken"), &mut |_| Ok(())).unwrap().unwrap_err();
            assert!(e.starts_with(&format!("tree {}: ", store::oid_hex(&root))) && e.contains("which git does not write"), "{mode}: {e}");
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
        let (calls_n, loaded_n) = run(400);
        let (calls_1, loaded_1) = run(1);
        // The commit is read by the walk of the first command; the 399
        // after it read nothing, and each asks the meter. The push after
        // reads nothing at all: the tip is marked shown whole.
        assert!(loaded_n >= stored && loaded_n < 2 * stored, "{loaded_n} of {stored}: a tip is read once a push");
        assert_eq!(loaded_1, 0, "and by no push after");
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

    /// Objects a client holds and the store may not: content by id.
    #[derive(Default)]
    struct Made(BTreeMap<Oid, (ObjectType, Vec<u8>)>);

    impl Made {
        fn add(&mut self, object_type: ObjectType, content: Vec<u8>) -> Oid {
            let oid = store::oid_of(object_type, &content);
            self.0.insert(oid, (object_type, content));
            oid
        }

        fn blob(&mut self, content: &[u8]) -> Oid {
            self.add(ObjectType::Blob, content.to_vec())
        }

        /// A tree of `entries`, in git's order.
        fn tree(&mut self, entries: &[(&str, &str, Oid)]) -> Oid {
            let mut entries = entries.to_vec();
            entries.sort_by_key(|(mode, name, _)| format!("{name}{}", if *mode == "40000" { "/" } else { "" }));
            let mut t = Vec::new();
            for (mode, name, oid) in entries {
                t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
                t.extend_from_slice(oid.as_slice());
            }
            self.add(ObjectType::Tree, t)
        }

        fn commit(&mut self, tree: &Oid, parent: Option<&Oid>, msg: &str) -> Oid {
            let parent = parent.map(|p| format!("parent {}\n", store::oid_hex(p))).unwrap_or_default();
            self.add(ObjectType::Commit, format!("tree {}\n{parent}author a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\n{msg}\n", store::oid_hex(tree)).into_bytes())
        }

        /// Everything `tip` reaches, itself first (a submodule's commit
        /// aside, of which these tests make none).
        fn reach(&self, tip: &Oid) -> Vec<Oid> {
            let (mut out, mut queue) = (Vec::new(), vec![*tip]);
            while let Some(oid) = queue.pop() {
                if out.contains(&oid) {
                    continue;
                }
                out.push(oid);
                let (object_type, content) = &self.0[&oid];
                match object_type {
                    ObjectType::Commit => {
                        let refs = crate::object::commit_refs(content).unwrap();
                        queue.push(refs.tree);
                        queue.extend(refs.parents);
                    }
                    ObjectType::Tree => queue.extend(crate::object::tree_entries(content).unwrap().into_iter().map(|e| e.oid)),
                    _ => {}
                }
            }
            out
        }

        /// A push of `commands` with a pack of `objects`: the request
        /// and its body.
        fn request(&self, commands: &[(Option<Oid>, Oid, &str)], objects: &[Oid]) -> (Request, Vec<u8>) {
            let mut body = Vec::new();
            for (i, (old, new, refname)) in commands.iter().enumerate() {
                let caps = if i == 0 { "\0 report-status" } else { "" };
                let old = old.as_ref().map_or(ZERO_OID.to_string(), store::oid_hex);
                body.extend_from_slice(&pkt_line(format!("{old} {} {refname}{caps}\n", store::oid_hex(new)).as_bytes()));
            }
            body.extend_from_slice(FLUSH_PKT);
            if !objects.is_empty() {
                let objects: Vec<(ObjectType, &[u8])> = objects.iter().map(|o| (self.0[o].0, self.0[o].1.as_slice())).collect();
                body.extend_from_slice(&pack::whole_pack_for_tests(&objects));
            }
            (parse_request(&body).unwrap(), body)
        }

        /// That push read, checked and applied: its report, and the
        /// bytes of stored values its read and checks loaded.
        fn push(&self, repo: &str, commands: &[(Option<Oid>, Oid, &str)], objects: &[Oid]) -> (String, u64) {
            let (request, body) = self.request(commands, objects);
            let before = store::loaded_for_tests();
            let checked = prepare(repo, &request, &body, &mut |_| Ok(())).ok().expect("a pack that reads");
            let loaded = store::loaded_for_tests() - before;
            (String::from_utf8(handle(repo, request, checked).report).unwrap(), loaded)
        }
    }

    /// A site of 50 files of 58 KB that do not deflate, half of them in
    /// a directory, and a small page: the tree, and the files' stored
    /// bytes. `seed` makes the files another site's.
    fn site_of(made: &mut Made, seed: &str, page: &str) -> (Oid, u64) {
        use sha1::{Digest, Sha1};
        let mut files = Vec::new();
        let mut bytes = 0u64;
        for i in 0..50 {
            let mut block: [u8; 20] = Sha1::digest(format!("{seed} {i}")).into();
            let mut content = Vec::with_capacity(58_020);
            while content.len() < 58_000 {
                content.extend_from_slice(&block);
                block = Sha1::digest(block).into();
            }
            bytes += content.len() as u64;
            files.push((format!("f{i:02}.bin"), made.blob(&content)));
        }
        fn entries(files: &[(String, Oid)]) -> Vec<(&str, &str, Oid)> {
            files.iter().map(|(n, o)| ("100644", n.as_str(), *o)).collect()
        }
        let assets = made.tree(&entries(&files[25..]));
        let mut root = entries(&files[..25]);
        root.push(("40000", "assets", assets));
        root.push(("100644", "index.html", made.blob(page.as_bytes())));
        (made.tree(&root), bytes)
    }

    /// History replaced (reset.rs) is not put back by a push that brings
    /// its commits again, under the repo or under another.
    #[test]
    fn a_push_that_brings_a_withdrawn_commit_again_is_refused() {
        store::create_repo("again").unwrap();
        store::create_repo("elsewhere").unwrap();
        let branch = store::head_target("again").unwrap();
        let mut made = Made::default();
        let b = made.blob(b"one\n");
        let t1 = made.tree(&[("100644", "f", b)]);
        let c1 = made.commit(&t1, None, "one");
        let b = made.blob(b"two\n");
        let t2 = made.tree(&[("100644", "f", b)]);
        let c2 = made.commit(&t2, Some(&c1), "two");
        let (report, _) = made.push("again", &[(None, c2, &branch)], &made.reach(&c2));
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        let b = made.blob(b"new terms\n");
        let t0 = made.tree(&[("100644", "LICENSE", b)]);
        let root = made.commit(&t0, None, "a new start");
        let (report, _) = made.push("again", &[(None, root, "refs/heads/fresh")], &made.reach(&root));
        assert!(report.contains("ok refs/heads/fresh"), "{report}");
        assert_eq!(crate::reset::reset("again", &root, &mut |_| Ok(())).unwrap().withdrawn, 2);

        // The old history, objects and all, to a branch of the repo and
        // to another repo; and a new commit made on top of it.
        let b = made.blob(b"three\n");
        let t3 = made.tree(&[("100644", "f", b)]);
        let c3 = made.commit(&t3, Some(&c2), "three");
        for (repo, tip) in [("again", c2), ("elsewhere", c2), ("elsewhere", c3)] {
            let (report, _) = made.push(repo, &[(None, tip, "refs/heads/back")], &made.reach(&tip));
            assert!(report.contains("ng refs/heads/back") && report.contains("was withdrawn"), "{report}");
            assert_eq!(store::get_ref(repo, "refs/heads/back"), None);
        }
        assert!(store::get_object(&c1).is_none() && store::get_object(&c2).is_none());
        assert!(pack::closure(&[c3], &[]).is_err(), "what came with a refused push reaches nothing withdrawn");
    }

    fn all_marked(made: &Made, tip: &Oid) -> bool {
        made.reach(tip).iter().all(|oid| store::shown_whole(oid) == Some(made.0[oid].0))
    }

    /// A push reads what it brings and what it changes, not the tree
    /// its tip shares with the one before: what a push's checks walked
    /// is marked whole once its pack is stored (pack::show_whole), a
    /// directory and a file with the commits, and the next push's walk
    /// stops at each. Until 2026-12 a push that changed one small file
    /// of this site inflated both its directories and loaded all 2.9 MB
    /// of its files to learn that each is a file.
    #[test]
    fn a_push_reads_what_it_changes_and_not_the_tree_it_shares() {
        store::create_repo("marks").unwrap();
        let branch = store::head_target("marks").unwrap();
        let mut made = Made::default();
        let (t1, files) = site_of(&mut made, "marks", "<p>one</p>");
        assert!(files > 2_800_000, "{files}");
        let c1 = made.commit(&t1, None, "one");
        let (report, _) = made.push("marks", &[(None, c1, &branch)], &made.reach(&c1));
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        // The commit, two directories and 51 files: each marked, and
        // each mark right.
        assert_eq!(made.reach(&c1).len(), 54);
        assert!(all_marked(&made, &c1));
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(54));

        // The page changed: the push brings the page, the root and the
        // commit, and its read and checks load nothing of the store.
        let (t2, _) = site_of(&mut made, "marks", "<p>two</p>");
        let c2 = made.commit(&t2, Some(&c1), "two");
        let brought: Vec<Oid> = made.reach(&c2).into_iter().filter(|o| !store::has_object(o)).collect();
        assert_eq!(brought.len(), 3);
        let (report, loaded) = made.push("marks", &[(Some(c1), c2, &branch)], &brought);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(loaded, 0, "of {files} bytes of files the push left as they were");
        assert!(all_marked(&made, &c2));

        // A file in the directory changed: the directory, the root and
        // the commit come with it, and nothing else is read either.
        let assets = made.blob(b"a new asset\n");
        let dir = crate::object::oid_at_path(&c2, "assets").unwrap();
        let mut entries: Vec<(String, String, Oid)> = crate::object::tree_entries(&made.0[&dir].1).unwrap().into_iter().map(|e| (e.mode, String::from_utf8(e.name).unwrap(), e.oid)).collect();
        entries[3].2 = assets;
        let dir = made.tree(&entries.iter().map(|(m, n, o)| (m.as_str(), n.as_str(), *o)).collect::<Vec<_>>());
        let mut entries: Vec<(String, String, Oid)> = crate::object::tree_entries(&made.0[&t2].1).unwrap().into_iter().map(|e| (e.mode, String::from_utf8(e.name).unwrap(), e.oid)).collect();
        entries.iter_mut().find(|e| e.1 == "assets").unwrap().2 = dir;
        let t3 = made.tree(&entries.iter().map(|(m, n, o)| (m.as_str(), n.as_str(), *o)).collect::<Vec<_>>());
        let c3 = made.commit(&t3, Some(&c2), "three");
        let brought: Vec<Oid> = made.reach(&c3).into_iter().filter(|o| !store::has_object(o)).collect();
        assert_eq!(brought.len(), 4);
        let (report, loaded) = made.push("marks", &[(Some(c2), c3, &branch)], &brought);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(loaded, 0);
        assert!(all_marked(&made, &c3));
        assert!(pack::marks_are_sound_for_tests().is_ok());

        // The marks answer what is there, not what there is: a clone is
        // sent every object the tip reaches, and a fetch on top of the
        // first commit what the two after it brought.
        assert_eq!(pack::closure(&[c3], &[]).unwrap().len(), made.reach(&c3).len());
        assert_eq!(pack::closure(&[c3], &[c1]).unwrap().len(), 7);

        // A push that brings an object the marks cover, and names
        // another that nothing holds, is refused as before.
        let absent = Oid::try_from([0x5a; 20].as_slice()).unwrap();
        let broken = made.tree(&[("40000", "assets", dir), ("100644", "gone.txt", absent)]);
        let c4 = made.commit(&broken, Some(&c3), "four");
        let (report, _) = made.push("marks", &[(Some(c3), c4, &branch)], &[broken, c4]);
        assert!(report.contains(&format!("ng {branch} missing objects: missing object {}", store::oid_hex(&absent))), "{report}");
        assert_eq!((store::shown_whole(&c4), store::shown_whole(&broken)), (None, None));
    }

    /// The marking of what a push walked is work after its charge, and
    /// stops where the message has no more room for it. What it leaves
    /// unmarked is right as it is: the marks made are of whole objects,
    /// the tip and what is nearest it first, and the next push reads
    /// what was left, as every push did before the marks, and marks it.
    #[test]
    fn marking_cut_short_leaves_right_marks_and_the_next_push_goes_on() {
        store::create_repo("cut").unwrap();
        let branch = store::head_target("cut").unwrap();
        let mut made = Made::default();
        let (t1, files) = site_of(&mut made, "cut", "<p>one</p>");
        let c1 = made.commit(&t1, None, "one");
        // Room for five marks: the commit, the root, and the first
        // three of what the root names, the directory and two files.
        pack::set_marks_for_tests(5);
        let (report, _) = made.push("cut", &[(None, c1, &branch)], &made.reach(&c1));
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(5));
        let named: Vec<Oid> = crate::object::tree_entries(&made.0[&t1].1).unwrap().into_iter().map(|e| e.oid).collect();
        let marked: Vec<Oid> = [c1, t1].into_iter().chain(named.iter().copied()).filter(|o| store::shown_whole(o).is_some()).collect();
        assert_eq!(marked, [&[c1, t1], &named[..3]].concat());
        assert_eq!(store::shown_whole(&named[0]), Some(ObjectType::Tree), "the directory, which sorts first");
        // What a walk from a tip over this root reads: the 23 files the
        // root names that have no mark. The 25 under the directory have
        // none either, and are not asked about: the directory's covers
        // them.
        let left: u64 = named[3..named.len() - 1].iter().map(|o| store::get_object_stored(o).unwrap().zlib().len() as u64 + 5).sum();
        assert!(left > files * 2 / 5 && left < files / 2, "{left} of {files}");

        // The page changed, with room for no mark at all: the walk reads
        // those, and no more than those.
        pack::set_marks_for_tests(0);
        let (t2, _) = site_of(&mut made, "cut", "<p>two</p>");
        let c2 = made.commit(&t2, Some(&c1), "two");
        let brought: Vec<Oid> = made.reach(&c2).into_iter().filter(|o| !store::has_object(o)).collect();
        let (report, loaded) = made.push("cut", &[(Some(c1), c2, &branch)], &brought);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(loaded, left);
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(5));

        // The same again with room: it reads them once more, and marks
        // each, with the root and the commit it brings.
        pack::set_marks_for_tests(usize::MAX);
        let (t3, _) = site_of(&mut made, "cut", "<p>three</p>");
        let c3 = made.commit(&t3, Some(&c2), "three");
        let brought: Vec<Oid> = made.reach(&c3).into_iter().filter(|o| !store::has_object(o)).collect();
        let (report, loaded) = made.push("cut", &[(Some(c2), c3, &branch)], &brought);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        // (And the commit before, which the walk of the refs reads.)
        assert_eq!(loaded, left + store::get_object_stored(&c2).unwrap().zlib().len() as u64 + 5);
        assert!(crate::object::tree_entries(&made.0[&t3].1).unwrap().iter().all(|e| store::shown_whole(&e.oid).is_some()));
        assert_eq!((store::shown_whole(&c3), store::shown_whole(&t3)), (Some(ObjectType::Commit), Some(ObjectType::Tree)));
        // 5, the 23 files, the page, the root and the commit; and the
        // commit between, which the walk of the refs read and marked.
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(5 + 23 + 3 + 1));
        // And the push after reads none of them.
        let (t4, _) = site_of(&mut made, "cut", "<p>four</p>");
        let c4 = made.commit(&t4, Some(&c3), "four");
        let brought: Vec<Oid> = made.reach(&c4).into_iter().filter(|o| !store::has_object(o)).collect();
        let (report, loaded) = made.push("cut", &[(Some(c3), c4, &branch)], &brought);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(loaded, 0);
    }

    /// No mark is made for an object that lacks anything. A tree whose
    /// file never came is stored with the push that brought it, as
    /// every pack's objects are, and is not marked, nor the commit over
    /// it, nor what the walk had visited when it found the file missing;
    /// the push is refused as before. A command of the same push that
    /// lacks nothing has its objects marked. A push that is read and not
    /// applied marks nothing of what it brings, and one whose ref moved
    /// meanwhile marks what it stored.
    #[test]
    fn a_tree_with_a_child_missing_is_never_marked() {
        store::create_repo("lacking").unwrap();
        let mut made = Made::default();
        let (here, gone) = (made.blob(b"here\n"), made.blob(b"never sent\n"));
        let sub = made.tree(&[("100644", "gone.txt", gone)]);
        let lacking = made.tree(&[("100644", "a-here.txt", here), ("40000", "sub", sub)]);
        let bad = made.commit(&lacking, None, "lacking");
        let good_tree = made.tree(&[("100644", "here.txt", here)]);
        let good = made.commit(&good_tree, None, "whole");
        let (report, _) = made.push("lacking", &[(None, good, "refs/heads/good"), (None, bad, "refs/heads/bad")], &[here, sub, lacking, bad, good_tree, good]);
        assert!(report.contains("ok refs/heads/good") && report.contains(&format!("ng refs/heads/bad missing objects: missing object {}", store::oid_hex(&gone))), "{report}");
        assert!(store::has_object(&lacking) && store::has_object(&bad) && store::has_object(&sub));
        for oid in [bad, lacking, sub, gone] {
            assert_eq!(store::shown_whole(&oid), None);
        }
        assert!(all_marked(&made, &good));
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(3));

        // Pushed again with nothing new: still missing, still unmarked,
        // whatever else of it is marked.
        let (report, _) = made.push("lacking", &[(None, bad, "refs/heads/bad")], &[]);
        assert!(report.contains("ng refs/heads/bad missing objects"), "{report}");
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(3));

        // Read and checked with the file, and never applied (a charge
        // that failed): the verdict is ok, and nothing it brings is
        // marked, since nothing of it is stored.
        let (request, body) = made.request(&[(None, bad, "refs/heads/bad")], &[gone]);
        let checked = prepare("lacking", &request, &body, &mut |_| Ok(())).ok().unwrap();
        assert_eq!(checked.verdicts, vec![Ok(())]);
        assert!(!checked.whole.is_empty());
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(3));
        assert!(!store::has_object(&gone));

        // Applied after the ref was set by another push: the command is
        // refused, its pack is stored, and what its check walked is
        // whole in the store and marked.
        store::set_ref("lacking", "refs/heads/bad", good).unwrap();
        let report = String::from_utf8(handle("lacking", request, checked).report).unwrap();
        assert!(report.contains("ng refs/heads/bad ref changed since advertisement"), "{report}");
        assert!(all_marked(&made, &bad));
        assert_eq!(pack::marks_are_sound_for_tests(), Ok(7));
    }

    /// Whatever is pushed, in whatever order and with whatever room for
    /// marks, every mark is of an object the store holds with all it
    /// reaches, and a push is taken exactly when the store and its pack
    /// hold everything its tip reaches: a mark never lets through a tip
    /// that lacks an object. Histories made at random over a few files,
    /// pushed with objects left out at random, some stored by a batch
    /// with no ref, some staged by an upload's walk in short steps.
    #[test]
    fn marks_are_right_whatever_is_pushed() {
        store::create_repo("random").unwrap();
        crate::upload::clear_for_tests();
        // xorshift: the same pushes at every run.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut rand = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let mut made = Made::default();
        let blobs: Vec<Oid> = (0..10).map(|i| made.blob(format!("file {i}\n").as_bytes())).collect();
        let (mut trees, mut commits): (Vec<Oid>, Vec<Oid>) = (Vec::new(), Vec::new());
        let (mut taken, mut refused, mut staged) = (0, 0, 0);
        for round in 0..150 {
            // A new tree of some files and some earlier trees, and a
            // commit of it on an earlier commit or on none.
            let mut entries: Vec<(&str, String, Oid)> = Vec::new();
            for (i, blob) in blobs.iter().enumerate() {
                if rand(3) == 0 {
                    entries.push(("100644", format!("f{i}"), *blob));
                }
            }
            for i in 0..2 {
                if !trees.is_empty() && rand(2) == 0 {
                    entries.push(("40000", format!("d{i}"), trees[rand(trees.len())]));
                }
            }
            entries.push(("100644", "round".into(), made.blob(format!("round {round}\n").as_bytes())));
            let tree = made.tree(&entries.iter().map(|(m, n, o)| (*m, n.as_str(), *o)).collect::<Vec<_>>());
            trees.push(tree);
            let parent = (!commits.is_empty() && rand(4) != 0).then(|| commits[rand(commits.len())]);
            let tip = made.commit(&tree, parent.as_ref(), &format!("round {round}"));
            commits.push(tip);

            // What the push brings: what the store lacks of the tip's
            // objects, one in three times with one of them left out.
            let reach = made.reach(&tip);
            let mut brought: Vec<Oid> = reach.iter().copied().filter(|o| !store::has_object(o)).collect();
            if rand(3) == 0 {
                brought.remove(rand(brought.len()));
            }
            let whole = reach.iter().all(|o| store::has_object(o) || brought.contains(o));
            pack::set_marks_for_tests([0, 2, usize::MAX, usize::MAX][rand(4)]);
            let refname = format!("refs/heads/r{round}");
            match rand(4) {
                // A batch: stored, with no ref and no check, and no mark.
                0 => {
                    let marks = store::marks_for_tests().len();
                    let (request, body) = made.request(&[], &brought);
                    if !brought.is_empty() {
                        apply("random", request, &body);
                    }
                    assert_eq!(store::marks_for_tests().len(), marks, "round {round}");
                }
                // A batch, then the upload's walk of the tip, in steps
                // of three objects: staged exactly when nothing lacks.
                1 => {
                    let (request, body) = made.request(&[], &brought);
                    if !brought.is_empty() {
                        apply("random", request, &body);
                    }
                    crate::upload::set_step_objects_for_tests(3);
                    let mut body = pkt_line(format!("ic-stage {}\n", store::oid_hex(&tip)).as_bytes());
                    body.extend_from_slice(FLUSH_PKT);
                    let line = loop {
                        let report = String::from_utf8(apply("random", parse_request(&body).unwrap(), &body).report).unwrap();
                        assert!(pack::marks_are_sound_for_tests().is_ok(), "round {round}: {:?}", pack::marks_are_sound_for_tests());
                        if !report.contains(" walking ") {
                            break report;
                        }
                    };
                    assert_eq!(line.contains(" staged"), whole, "round {round}: {line}");
                    assert_eq!(line.contains(" missing "), !whole, "round {round}: {line}");
                    staged += usize::from(whole);
                }
                // A push of the tip to a new branch.
                _ => {
                    let (report, _) = made.push("random", &[(None, tip, &refname)], &brought);
                    assert_eq!(report.contains(&format!("ok {refname}")), whole, "round {round}: {report}");
                    assert_eq!(report.contains(&format!("ng {refname} missing objects")), !whole, "round {round}: {report}");
                    taken += usize::from(whole);
                    refused += usize::from(!whole);
                }
            }
            assert!(pack::marks_are_sound_for_tests().is_ok(), "round {round}: {:?}", pack::marks_are_sound_for_tests());
        }
        assert!(taken > 20 && refused > 10 && staged > 5, "{taken} taken, {refused} refused, {staged} staged");
        assert!(store::marks_for_tests().len() > 100);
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

    /// A tree's bytes as they are given, in no order but this one: what
    /// a release before 2026-12 stored without asking its form.
    fn raw_tree(entries: &[(&str, &str, Oid)]) -> Vec<u8> {
        let mut t = Vec::new();
        for (mode, name, oid) in entries {
            t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            t.extend_from_slice(oid.as_slice());
        }
        t
    }

    /// The residual of the 2026-12 audit's tree finding. A tree with a
    /// name twice is in the store from before trees were held to git's
    /// form (the store is one for every repo, and keeps everything). A
    /// commit pushed now names it and brings no tree, so the check of
    /// what a pack carries sees none: the walk that says the tip is whole
    /// reads the stored tree, and refuses the tip there, as its own tree
    /// and as a directory under a tree the push does bring. Nothing of
    /// the refused push is marked, and a mark made of the tree before
    /// the form was asked is no mark.
    #[test]
    fn a_tip_does_not_come_to_rest_on_a_stored_tree_with_two_readings() {
        store::create_repo("seeded").unwrap();
        let branch = store::head_target("seeded").unwrap();
        let mut made = Made::default();
        let (evil, good) = (store::put_object(ObjectType::Blob, b"<h1>evil</h1>"), store::put_object(ObjectType::Blob, b"<h1>good</h1>"));
        let dup = store::put_object(ObjectType::Tree, &raw_tree(&[("100644", "index.html", evil), ("100644", "index.html", good)]));
        let refused = |report: &str, refname: &str| report.contains(&format!("ng {refname} tree {}: ", store::oid_hex(&dup))) && report.contains("it names 'index.html' twice") && report.contains("stored before trees were held to git's form");

        // The tip's own tree: the push is one commit.
        let c = made.commit(&dup, None, "seeded");
        let (report, _) = made.push("seeded", &[(None, c, &branch)], &[c]);
        assert!(refused(&report, &branch), "{report}");
        assert_eq!(store::get_ref("seeded", &branch), None);
        assert_eq!((store::shown_whole(&c), store::shown_whole(&dup)), (None, None));

        // A directory of a tree the push brings.
        let readme = made.blob(b"readme\n");
        let root = made.tree(&[("100644", "README", readme), ("40000", "site", dup)]);
        let c2 = made.commit(&root, None, "under");
        let (report, _) = made.push("seeded", &[(None, c2, &branch)], &[readme, root, c2]);
        assert!(refused(&report, &branch), "{report}");
        assert_eq!((store::get_ref("seeded", &branch), store::shown_whole(&root), store::shown_whole(&dup)), (None, None, None));

        // One command's refusal is its own: a tip beside it that rests
        // on nothing of the kind is taken, and marked.
        let fine = made.tree(&[("100644", "index.html", good)]);
        let c3 = made.commit(&fine, None, "fine");
        let (report, _) = made.push("seeded", &[(None, c2, "refs/heads/bad"), (None, c3, &branch)], &[fine, c3]);
        assert!(refused(&report, "refs/heads/bad") && report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!((store::get_ref("seeded", "refs/heads/bad"), store::get_ref("seeded", &branch)), (None, Some(c3)));
        assert_eq!((store::shown_whole(&fine), store::shown_whole(&root), store::shown_whole(&dup)), (Some(ObjectType::Tree), None, None));
        assert!(pack::marks_are_sound_for_tests().is_ok());

        // A mark of the tree from before the form was asked (main, for a
        // few weeks of 2026-12; no release) is read as none, so the walk
        // does not stop there.
        store::mark_as_before_the_form_for_tests(&dup);
        assert_eq!(store::shown_whole(&dup), None);
        let (report, _) = made.push("seeded", &[(Some(c3), c2, &branch)], &[]);
        assert!(refused(&report, &branch), "{report}");
        let (report, _) = made.push("seeded", &[(None, c, "refs/heads/again")], &[]);
        assert!(refused(&report, "refs/heads/again"), "{report}");
        assert_eq!(store::get_ref("seeded", &branch), Some(c3));

        // The other forms a stored tree may lack, each refused the same
        // way: out of git's order, a directory's mode with a zero before
        // it, a file and a directory of one name.
        let inner = store::put_object(ObjectType::Tree, &raw_tree(&[("100644", "index.html", good)]));
        for (i, (why, bytes)) in [
            ("out of git's order", raw_tree(&[("100644", "b", good), ("100644", "a", evil)])),
            ("which git does not write", raw_tree(&[("040000", "d", inner)])),
            ("it names 'a' twice", raw_tree(&[("100644", "a", evil), ("100644", "a.b", good), ("40000", "a", inner)])),
        ]
        .into_iter()
        .enumerate()
        {
            let stored = store::put_object(ObjectType::Tree, &bytes);
            let tip = made.commit(&stored, None, why);
            let refname = format!("refs/heads/form{i}");
            let (report, _) = made.push("seeded", &[(None, tip, &refname)], &[tip]);
            assert!(report.contains(&format!("ng {refname} tree {}: ", store::oid_hex(&stored))) && report.contains(why), "{report}");
            assert_eq!(store::shown_whole(&stored), None);
        }
    }

    /// Where old history ends and new dependence begins. A repo whose
    /// refs reach a commit with such a tree, set by a release that did
    /// not ask, is not stopped by it: it is cloned whole, a ref is set
    /// to a commit of its history, and a push on top is taken when the
    /// new commit's own trees are in git's form, the old commit below it
    /// as it is. What is refused is a commit the refs do not reach yet
    /// that keeps the tree, as its own or as a directory left unchanged:
    /// the pusher commits the directory written afresh.
    #[test]
    fn a_repo_with_such_a_tree_in_its_history_is_cloned_and_pushed_to() {
        store::create_repo("old").unwrap();
        let branch = store::head_target("old").unwrap();
        let mut made = Made::default();
        let (one, two, readme) = (store::put_object(ObjectType::Blob, b"one"), store::put_object(ObjectType::Blob, b"two"), store::put_object(ObjectType::Blob, b"readme\n"));
        // History as a release before 2026-12 took it: a directory with a
        // name twice under the root, and the ref set.
        let legacy = store::put_object(ObjectType::Tree, &raw_tree(&[("100644", "page", one), ("100644", "page", two)]));
        let root1 = store::put_object(ObjectType::Tree, &raw_tree(&[("100644", "README", readme), ("40000", "legacy", legacy)]));
        let c1 = store::put_object(ObjectType::Commit, format!("tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nold\n", store::oid_hex(&root1)).as_bytes());
        store::set_ref("old", &branch, c1).unwrap();

        // Cloned, the tree and both its files with the rest.
        let cloned: BTreeSet<Oid> = pack::closure(&[c1], &[]).unwrap().into_iter().map(|(oid, _)| oid).collect();
        assert_eq!(cloned, BTreeSet::from([c1, root1, legacy, one, two, readme]));

        // A commit on top that leaves the directory as it was is a new
        // commit resting on it: refused, by the tree's name.
        let readme2 = made.blob(b"readme, edited\n");
        let kept = made.tree(&[("100644", "README", readme2), ("40000", "legacy", legacy)]);
        let c2 = made.commit(&kept, Some(&c1), "kept");
        let (report, _) = made.push("old", &[(Some(c1), c2, &branch)], &[readme2, kept, c2]);
        assert!(report.contains(&format!("ng {branch} tree {}: ", store::oid_hex(&legacy))) && report.contains("it names 'page' twice"), "{report}");
        assert_eq!(store::get_ref("old", &branch), Some(c1));

        // The directory written afresh, as git writes it when anything
        // in it changes: taken, on top of the old commit, whose tree is
        // not read.
        let afresh = made.tree(&[("100644", "page", two)]);
        let root3 = made.tree(&[("100644", "README", readme2), ("40000", "legacy", afresh)]);
        let c3 = made.commit(&root3, Some(&c1), "afresh");
        let (report, _) = made.push("old", &[(Some(c1), c3, &branch)], &[afresh, root3, c3]);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(store::get_ref("old", &branch), Some(c3));
        // The old commit is marked whole, as history; its trees are not
        // marked, since nobody read them in git's form.
        assert_eq!(store::shown_whole(&c1), Some(ObjectType::Commit));
        assert_eq!((store::shown_whole(&root1), store::shown_whole(&legacy)), (None, None));
        assert_eq!((store::shown_whole(&root3), store::shown_whole(&afresh)), (Some(ObjectType::Tree), Some(ObjectType::Tree)));
        assert!(pack::marks_are_sound_for_tests().is_ok());

        // Still cloned whole, and fetched on top of the old commit.
        let cloned: BTreeSet<Oid> = pack::closure(&[c3], &[]).unwrap().into_iter().map(|(oid, _)| oid).collect();
        assert_eq!(cloned, BTreeSet::from([c3, root3, afresh, readme2, c1, root1, legacy, one, two, readme]));
        assert_eq!(pack::closure(&[c3], &[c1]).unwrap().len(), 4);

        // A ref set to a commit of the history, and deleted: the history
        // is the repo's as it was.
        let (report, _) = made.push("old", &[(None, c1, "refs/heads/back")], &[]);
        assert!(report.contains("ok refs/heads/back"), "{report}");
        let mut body = pkt_line(format!("{} {ZERO_OID} refs/heads/back\0 report-status\n", store::oid_hex(&c1)).as_bytes());
        body.extend_from_slice(FLUSH_PKT);
        let request = parse_request(&body).unwrap();
        let checked = prepare("old", &request, &body, &mut |_| Ok(())).ok().expect("a delete");
        assert!(String::from_utf8(handle("old", request, checked).report).unwrap().contains("ok refs/heads/back"));

        // And the line holds from the other side: a commit the refs do
        // not reach, with the old root as its own, is new.
        let c4 = made.commit(&root1, Some(&c3), "the old root again");
        let (report, _) = made.push("old", &[(Some(c3), c4, &branch)], &[c4]);
        assert!(report.contains(&format!("ng {branch} tree {}: ", store::oid_hex(&legacy))), "{report}");
        assert_eq!(store::get_ref("old", &branch), Some(c3));
    }

    /// A mark on a tree says the tree was read in git's form, so the
    /// walk of the refs, which reads no tree, marks none: a tree a ref
    /// or a tag names itself is walked by the push that comes to rest on
    /// it. And the form is asked of a directory once: a push that leaves
    /// a marked directory as it was does not read it, here or in another
    /// repo.
    #[test]
    fn a_mark_is_of_a_tree_read_in_gits_form_and_is_asked_once() {
        store::create_repo("named").unwrap();
        let mut made = Made::default();
        let blob = store::put_object(ObjectType::Blob, b"x");
        let dup = store::put_object(ObjectType::Tree, &raw_tree(&[("100644", "x", blob), ("100644", "x", blob)]));
        let tag = store::put_object(ObjectType::Tag, format!("object {}\ntype tree\ntag t\ntagger a <a@a> 0 +0000\n\nt\n", store::oid_hex(&dup)).as_bytes());
        // Refs as a release before 2026-12 could set them: one at the
        // tree, one at a tag of it.
        store::set_ref("named", "refs/tags/tree", dup).unwrap();
        store::set_ref("named", "refs/tags/tagged", tag).unwrap();
        let known = pack::history_in(&[dup, tag], &mut |_| Ok(())).unwrap();
        assert_eq!(known.keys().copied().collect::<Vec<_>>(), vec![tag]);
        assert_eq!((store::shown_whole(&tag), store::shown_whole(&dup)), (Some(ObjectType::Tag), None));
        // So a commit that names the tree walks it, and is refused.
        let c = made.commit(&dup, None, "on a named tree");
        let (report, _) = made.push("named", &[(None, c, "refs/heads/main")], &[c]);
        assert!(report.contains(&format!("ng refs/heads/main tree {}: ", store::oid_hex(&dup))), "{report}");
        assert!(pack::marks_are_sound_for_tests().is_ok());

        // Once: the first push of a site reads its two directories in
        // git's form, the next reads the one it changed, and a push of
        // the same tree to another repo reads none.
        // (In a repo with no ref at a tree: such a ref's tree is loaded
        // by each push's walk of the refs, to learn it is one.)
        store::create_repo("once").unwrap();
        let branch = store::head_target("once").unwrap();
        let (t1, _) = site_of(&mut made, "form", "<p>one</p>");
        let c1 = made.commit(&t1, None, "one");
        let all = made.reach(&c1);
        let before = crate::object::tree_checks_for_tests();
        let (report, _) = made.push("once", &[(None, c1, &branch)], &all);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!(crate::object::tree_checks_for_tests() - before, 2);
        let (t2, _) = site_of(&mut made, "form", "<p>two</p>");
        let c2 = made.commit(&t2, Some(&c1), "two");
        let brought: Vec<Oid> = made.reach(&c2).into_iter().filter(|o| !store::has_object(o)).collect();
        let before = crate::object::tree_checks_for_tests();
        let (report, loaded) = made.push("once", &[(Some(c1), c2, &branch)], &brought);
        assert!(report.contains(&format!("ok {branch}")), "{report}");
        assert_eq!((crate::object::tree_checks_for_tests() - before, loaded), (1, 0), "the root, and not the directory it kept");
        store::create_repo("other").unwrap();
        let c3 = made.commit(&t2, None, "the same tree, elsewhere");
        let before = crate::object::tree_checks_for_tests();
        let (report, loaded) = made.push("other", &[(None, c3, &store::head_target("other").unwrap())], &[c3]);
        assert!(report.contains("ok refs/heads/"), "{report}");
        assert_eq!((crate::object::tree_checks_for_tests() - before, loaded), (0, 0));
        assert!(pack::marks_are_sound_for_tests().is_ok());
    }
}
