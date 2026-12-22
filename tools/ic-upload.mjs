#!/usr/bin/env node
// Push a history too large for one push: its objects first, over as many
// requests as it takes, then an ordinary `git push` that sends nothing
// (crates/git/src/upload.rs; docs/TENANCY.md, "Large histories").
//
//   node tools/ic-upload.mjs <remote> [<ref>[:<remote-ref>]] [options]
//
//   <remote>      the repo's push URL, as git uses it:
//                 https://ic:<token>@<canister>.raw.icp0.io/<repo>.git
//                 (or without the token, given in IC_GIT_TOKEN)
//   <ref>         the local ref or commit to push (default HEAD)
//   <remote-ref>  where it goes (default: <ref> if it names a branch,
//                 else refs/heads/main)
//
//   --dir <path>     the local repository (default: the current directory)
//   --jobs <n>       requests in flight at once (default 4)
//   --batch <bytes>  the most bytes a request carries (default 1800000)
//   --no-push        stop once the tip is staged
//
// Run it again after any failure: it asks the canister which objects it
// lacks and sends only those. Needs node 18 and git; nothing else.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import http from "node:http";
import https from "node:https";
import { deflateSync } from "node:zlib";

const TYPES = { commit: 1, tree: 2, blob: 3, tag: 4 };
const HAVE_MAX = 50_000;
// The most a batch's objects come to inflated. The canister reads a
// request's pack whole, inflating, hashing and storing each object within
// one message's budget, and refuses a pack past 256 MiB inflated
// (crates/git/src/pack.rs MAX_PACK_INFLATED): a batch of compressible
// objects is cut here, well inside both, and any one object (at most
// MAX_OBJECT, 64 MiB) still fits a batch of its own.
const BATCH_INFLATED = 64 << 20;

function usage(msg) {
  if (msg) console.error(`ic-upload: ${msg}`);
  console.error("usage: node tools/ic-upload.mjs <remote> [<ref>[:<remote-ref>]] [--dir <path>] [--jobs <n>] [--batch <bytes>] [--no-push]");
  process.exit(2);
}

function parseArgs(argv) {
  const opts = { dir: process.cwd(), jobs: 4, batch: 1_800_000, push: true, positional: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => argv[++i] ?? usage(`${a} needs a value`);
    if (a === "--dir") opts.dir = value();
    else if (a === "--jobs") opts.jobs = Math.max(1, parseInt(value(), 10) || 1);
    else if (a === "--batch") opts.batch = Math.max(100_000, Math.min(1_900_000, parseInt(value(), 10) || 0));
    else if (a === "--no-push") opts.push = false;
    else if (a === "-h" || a === "--help") usage();
    else if (a.startsWith("--")) usage(`unknown option ${a}`);
    else opts.positional.push(a);
  }
  if (opts.positional.length < 1 || opts.positional.length > 2) usage();
  return opts;
}

// --- git ----------------------------------------------------------------------

function git(dir, args, input) {
  const r = spawnSync("git", ["-C", dir, ...args], { input, maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr.toString().trim()}`);
  return r.stdout;
}

// One `git cat-file --batch`, asked one object at a time.
class Objects {
  constructor(dir) {
    this.proc = spawn("git", ["-C", dir, "cat-file", "--batch"], { stdio: ["pipe", "pipe", "inherit"] });
    this.buf = Buffer.alloc(0);
    this.waiting = [];
    this.proc.stdout.on("data", (d) => {
      this.buf = Buffer.concat([this.buf, d]);
      this.drain();
    });
  }
  drain() {
    while (this.waiting.length) {
      const nl = this.buf.indexOf(10);
      if (nl < 0) return;
      const [oid, type, size] = this.buf.subarray(0, nl).toString().split(" ");
      if (type === "missing") throw new Error(`git cat-file: ${oid} missing`);
      const n = parseInt(size, 10);
      if (this.buf.length < nl + 1 + n + 1) return;
      const content = Buffer.from(this.buf.subarray(nl + 1, nl + 1 + n));
      this.buf = this.buf.subarray(nl + 1 + n + 1);
      this.waiting.shift()({ oid, type, content });
    }
  }
  read(oid) {
    return new Promise((resolve) => {
      this.waiting.push(resolve);
      this.proc.stdin.write(`${oid}\n`);
    });
  }
  close() {
    this.proc.stdin.end();
  }
}

// --- the wire -----------------------------------------------------------------

function pkt(line) {
  const b = Buffer.from(line);
  return Buffer.concat([Buffer.from((b.length + 4).toString(16).padStart(4, "0")), b]);
}
const FLUSH = Buffer.from("0000");

function pktLines(buf) {
  const lines = [];
  let pos = 0;
  while (pos + 4 <= buf.length) {
    const n = parseInt(buf.subarray(pos, pos + 4).toString(), 16);
    if (!n) {
      pos += 4;
      continue;
    }
    lines.push(buf.subarray(pos + 4, pos + n).toString().replace(/\n$/, ""));
    pos += n;
  }
  return lines;
}

function entryHeader(type, size) {
  const out = [];
  let byte = (TYPES[type] << 4) | (size & 0x0f);
  let rest = Math.floor(size / 16);
  while (rest > 0) {
    out.push(byte | 0x80);
    byte = rest & 0x7f;
    rest = Math.floor(rest / 128);
  }
  out.push(byte);
  return Buffer.from(out);
}

function packOf(entries) {
  const head = Buffer.alloc(12);
  head.write("PACK", 0);
  head.writeUInt32BE(2, 4);
  head.writeUInt32BE(entries.length, 8);
  const body = Buffer.concat([head, ...entries]);
  return Buffer.concat([body, createHash("sha1").update(body).digest()]);
}

class Remote {
  constructor(url) {
    const u = new URL(url);
    const token = decodeURIComponent(u.password || "") || process.env.IC_GIT_TOKEN;
    if (!token) usage("no push token: put it in the URL (https://ic:<token>@...) or in IC_GIT_TOKEN");
    u.username = "ic";
    u.password = token;
    this.gitUrl = u.toString();
    this.auth = "Basic " + Buffer.from(`ic:${token}`).toString("base64");
    this.base = new URL(url);
    this.base.username = "";
    this.base.password = "";
    this.repo = decodeURIComponent(this.base.pathname.replace(/^\//, "").replace(/\.git\/?$/, ""));
  }

  request(method, path, body) {
    const url = new URL(this.base.toString().replace(/\/?$/, "/") + path);
    const local = url.hostname.endsWith(".localhost");
    const lib = url.protocol === "https:" ? https : http;
    const headers = { Authorization: this.auth, Host: url.host };
    if (body) {
      headers["Content-Type"] = "application/x-git-receive-pack-request";
      headers["Content-Length"] = body.length;
    }
    return new Promise((resolve, reject) => {
      const req = lib.request(
        { method, hostname: local ? "127.0.0.1" : url.hostname, port: url.port || undefined, path: url.pathname + url.search, headers, servername: url.hostname },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
        },
      );
      req.setTimeout(300_000, () => req.destroy(new Error("no answer in 5 minutes")));
      req.on("error", reject);
      if (body) req.write(body);
      req.end();
    });
  }

  // The tips and haves the receive-pack advertisement offers.
  async advertised() {
    const r = await this.request("GET", "info/refs?service=git-receive-pack");
    if (r.status !== 200) throw new Error(`the advertisement: HTTP ${r.status}: ${r.body.toString().trim()}`);
    return pktLines(r.body)
      .filter((l) => /^[0-9a-f]{40} /.test(l))
      .map((l) => l.split("\0")[0].split(" "))
      .filter(([oid]) => !/^0{40}$/.test(oid))
      .map(([oid, name]) => ({ oid, name }));
  }

  // One request of uploads, until it is taken: the line it answers with.
  // What the canister may take later is waited for: a charge the hourly
  // allowance holds back (it says for how long), a cover the allowance or
  // the balance does not stretch to (an hour at most: the allowance comes
  // back over one), and a fault on the way (a few tries).
  async send(line, payload) {
    const body = Buffer.concat([line ? pkt(`${line}\n`) : Buffer.alloc(0), FLUSH, payload]);
    let faults = 0;
    let waited = 0;
    let busy = 0;
    for (;;) {
      let why;
      let answer;
      try {
        const r = await this.request("POST", "git-receive-pack", body);
        const text = r.body.toString();
        if (r.status === 200) {
          const lines = pktLines(r.body);
          if (lines[0] === "unpack ok") return lines[1] || "";
          why = (lines[0] || text).replace(/^unpack /, "");
          answer = true;
        } else {
          why = `HTTP ${r.status}: ${text.slice(0, 300).trim()}`;
          if (r.status === 401 || r.status === 404) throw new Error(why);
        }
      } catch (e) {
        if (e.message === why) throw e;
        why = e.message;
      }
      const hold = /fits again within (\d+) minutes/.exec(why);
      if (hold) {
        console.log(`ic-upload: ${why}; waiting`);
        await sleep(parseInt(hold[1], 10) * 60_000 + 5_000);
        continue;
      }
      if (/insufficient balance for push/.test(why)) {
        if (waited >= 60) throw new Error(why);
        waited += 1;
        console.log(`ic-upload: ${why}; waiting a minute for the hourly allowance (${waited} of 60)`);
        await sleep(60_000);
        continue;
      }
      // Every place for a walk or for parts is held by an upload that is
      // moving: one that stops gives its place up after five minutes, so
      // this is waited on for longer than a fault is.
      if (answer && /try again in a few minutes/.test(why)) {
        busy += 1;
        if (busy > BUSY_TRIES) throw new Error(why);
        console.log(`ic-upload: ${why}; again in ${BUSY_WAIT_MS / 1000} s (${busy} of ${BUSY_TRIES})`);
        await sleep(BUSY_WAIT_MS);
        continue;
      }
      if (answer && !/could not be charged|push again|try again/.test(why)) throw new Error(why);
      faults += 1;
      if (faults >= 8) throw new Error(`gave up after ${faults} tries: ${why}`);
      console.log(`ic-upload: ${why}; again in ${faults * 5} s`);
      await sleep(faults * 5_000);
    }
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// How long a place held by other uploads is waited for: past the five
// minutes after which one that has stopped gives its place up.
const BUSY_WAIT_MS = 30_000;
const BUSY_TRIES = 12;

// --- the upload ---------------------------------------------------------------

async function lacking(remote, oids) {
  const out = [];
  for (let i = 0; i < oids.length; i += HAVE_MAX) {
    const chunk = oids.slice(i, i + HAVE_MAX);
    const line = await remote.send("ic-have", Buffer.concat(chunk.map((o) => Buffer.from(o, "hex"))));
    const m = /^ic-have (\d+) ([0-9a-f]*)$/.exec(line);
    if (!m || parseInt(m[1], 10) !== chunk.length) throw new Error(`ic-have: an answer not understood: ${line}`);
    const bits = Buffer.from(m[2], "hex");
    chunk.forEach((o, j) => bits[j >> 3] & (1 << (j & 7)) && out.push(o));
  }
  return out;
}

async function sendParts(remote, obj, batch) {
  const size = obj.content.length;
  let offset = 0;
  let refusals = 0;
  for (;;) {
    const part = obj.content.subarray(offset, Math.min(size, offset + batch));
    let line;
    try {
      line = await remote.send(`ic-part ${obj.oid} ${obj.type} ${size} ${offset}`, part);
    } catch (e) {
      // The canister holds the object's parts up to another offset (an
      // answer lost on the way, or parts dropped at an upgrade): go on from
      // there.
      const at = /held (\d+) bytes, not \d+/.exec(e.message);
      if (!at) throw e;
      line = `held ${at[1]}`;
    }
    if (line.endsWith(" stored")) return;
    // Room that was there when the part was read and gone when it was
    // applied: asked again, as a walk's place is.
    const refused = /^ic-part \S+ refused: (.*)$/.exec(line);
    if (refused) {
      refusals += 1;
      if (refusals > BUSY_TRIES || !/try again in a few minutes/.test(refused[1])) throw new Error(refused[1]);
      console.log(`ic-upload: ${refused[1]}; again in ${BUSY_WAIT_MS / 1000} s (${refusals} of ${BUSY_TRIES})`);
      await sleep(BUSY_WAIT_MS);
      continue;
    }
    const held = /held (\d+)/.exec(line);
    if (!held) throw new Error(`ic-part: an answer not understood: ${line}`);
    offset = parseInt(held[1], 10);
  }
}

async function upload(remote, dir, oids, opts) {
  const objects = new Objects(dir);
  const inFlight = new Set();
  let sent = 0;
  let bytes = 0;
  const started = Date.now();
  const report = () => {
    const s = (Date.now() - started) / 1000;
    console.log(`ic-upload: ${sent}/${oids.length} objects, ${(bytes / 1e6).toFixed(1)} MB sent, ${s.toFixed(0)} s`);
  };
  const go = async (fn) => {
    while (inFlight.size >= opts.jobs) await Promise.race(inFlight);
    const p = fn().finally(() => inFlight.delete(p));
    inFlight.add(p);
  };
  let entries = [];
  let size = 12 + 20 + 4;
  let inflated = 0;
  let count = 0;
  const flush = async () => {
    if (!entries.length) return;
    const pack = packOf(entries);
    const n = count;
    entries = [];
    size = 12 + 20 + 4;
    inflated = 0;
    count = 0;
    await go(async () => {
      await remote.send(null, pack);
      sent += n;
      bytes += pack.length;
      if (sent % 2000 < n || sent === oids.length) report();
    });
  };
  for (const oid of oids) {
    const obj = await objects.read(oid);
    const entry = Buffer.concat([entryHeader(obj.type, obj.content.length), deflateSync(obj.content)]);
    if (entry.length + 36 > opts.batch) {
      // Too large for a request: in parts, one object at a time.
      await flush();
      while (inFlight.size) await Promise.race(inFlight);
      await sendParts(remote, obj, opts.batch);
      sent += 1;
      bytes += obj.content.length;
      report();
      continue;
    }
    if (size + entry.length > opts.batch || inflated + obj.content.length > BATCH_INFLATED) await flush();
    entries.push(entry);
    size += entry.length;
    inflated += obj.content.length;
    count += 1;
  }
  await flush();
  await Promise.all(inFlight);
  objects.close();
  return { seconds: (Date.now() - started) / 1000, bytes };
}

async function stage(remote, dir, tip, opts) {
  let refusals = 0;
  for (let step = 1; ; step++) {
    const line = await remote.send(`ic-stage ${tip}`, Buffer.alloc(0));
    if (line.endsWith(" staged")) return step;
    const missing = /^ic-stage [0-9a-f]{40} missing (.*)$/.exec(line);
    if (missing) {
      const oids = missing[1].split(" ");
      console.log(`ic-upload: the canister lacks ${oids.length} objects the tip reaches; sending them`);
      await upload(remote, dir, oids, opts);
      continue;
    }
    // The canister's walks are shared out (eight in all, two a repo): a
    // step that found no place when it was applied, another walk having
    // taken it meanwhile, says why, and is asked again in a while.
    const refused = /^ic-stage \S+ refused: (.*)$/.exec(line);
    if (refused) {
      refusals += 1;
      if (refusals > BUSY_TRIES) throw new Error(refused[1]);
      console.log(`ic-upload: ${refused[1]}; again in ${BUSY_WAIT_MS / 1000} s (${refusals} of ${BUSY_TRIES})`);
      await sleep(BUSY_WAIT_MS);
      continue;
    }
    const walking = /walking (\d+) (\d+)/.exec(line);
    if (walking) console.log(`ic-upload: staging: ${walking[1]} objects shown, ${walking[2]} queued`);
    else if (!/ moved$/.test(line)) throw new Error(`ic-stage: an answer not understood: ${line}`);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const remote = new Remote(opts.positional[0]);
  const [local, named] = (opts.positional[1] || "HEAD").split(":");
  const tip = git(opts.dir, ["rev-parse", "--verify", `${local}^{commit}`]).toString().trim();
  const branch = named || (local.startsWith("refs/heads/") ? local : /^[\w./-]+$/.test(local) && local !== "HEAD" && !/^[0-9a-f]{40}$/.test(local) ? `refs/heads/${local}` : "refs/heads/main");
  console.log(`ic-upload: ${remote.repo}: ${tip} to ${branch}`);

  const advertised = await remote.advertised();
  if (!advertised.some((a) => a.oid === tip)) {
    // What the canister's refs already reach, git need not list.
    const known = advertised.map((a) => a.oid).filter((o) => spawnSync("git", ["-C", opts.dir, "cat-file", "-e", o]).status === 0);
    const listed = git(opts.dir, ["rev-list", "--objects", tip, ...(known.length ? ["--not", ...known] : [])])
      .toString()
      .split("\n")
      .filter(Boolean)
      .map((l) => l.slice(0, 40));
    console.log(`ic-upload: ${listed.length} objects reach the tip; asking which the canister lacks`);
    const need = await lacking(remote, listed);
    console.log(`ic-upload: ${need.length} to send`);
    const up = await upload(remote, opts.dir, need, opts);
    console.log(`ic-upload: sent in ${up.seconds.toFixed(0)} s`);
    const steps = await stage(remote, opts.dir, tip, opts);
    console.log(`ic-upload: staged in ${steps} step${steps === 1 ? "" : "s"}`);
  } else {
    console.log("ic-upload: the canister has the tip already");
  }
  if (!opts.push) return;
  console.log(`ic-upload: git push ${tip}:${branch}`);
  const r = spawnSync("git", ["-C", opts.dir, "push", remote.gitUrl, `${tip}:${branch}`], { stdio: "inherit" });
  process.exit(r.status ?? 1);
}

main().catch((e) => {
  console.error(`ic-upload: ${e.message}`);
  process.exit(1);
});
