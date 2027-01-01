#!/usr/bin/env node
// F2 rung one (VISION.md section 2): the client-side verifier, as a CLI.
//
// Checks that what ic-git serves is what the on-chain ProvenanceRegistry
// attests, from the user's own trust domain.
//
// Two canisters are in it (docs/CANISTER_SPLIT.md). ic-git itself, the
// authority (--canister), publishes the registry records: its EOA owns the
// registry, and it writes a record only for bytes the git side proved are in
// the commit. The git canister (--git, pinned) serves the sites and holds the
// objects from the cut (step 16); until then the authority serves them too,
// and after it answers the old URLs with a permanent redirect to the git
// canister. A site is read from the host that serves it, and only from it:
//
//   S. the page came from one of the two pinned ids. With --host, from that
//      one, so a page the host only redirects fails; without it, the
//      authority's URL is fetched and the host is where the page came from.
//      Checks A and D then read that host (D clones from it), never a
//      canister a redirect led to.
//   A. served /site/<repo>/<path> carries X-Ic-Git-Commit equal to the
//      registry entry's commit (the canister's on-chain attestation);
//   B. sha256 of the artifact equals the registry entry's bundleHash;
//   C. (--contract) the deployed runtime bytecode is a trailing slice of
//      the attested creation bytecode (advisory: constructors that write
//      immutables legitimately transform it);
//   D. (if git is installed) an independent `git clone` of the repo from
//      the host that served the page contains the registry entry's commit,
//      and the blob at <commit>:<path> is byte-identical to what was
//      served. The commit git is given is the record's, as git names one
//      (40 hex digits, in a SHA-1 repository), never the served header's;
//      the path is looked up as a path, never parsed as a revision.
//   E. (site records) the served entrypoint's own markup references are
//      enforceable -- a port of the canister's site::unverifiable_subresource.
//      A matching hash on a page that pulls un-integrity'd code is a FAILED
//      verification, never a passed one (docs/ATTESTATION.md, step 1): this
//      record attests ONE blob, so a subresource without SRI is covered by
//      nothing and a hostile gateway can swap it while A-D all pass. Checked
//      here independently because the publish-time guard is not retroactive:
//      records written before it shipped may cover pages that fail it.
//
// Zero dependencies (node >= 18: fetch + crypto). The one piece of
// precomputation is the registry getter's 4-byte selector, because node has
// no keccak256: get(string) -> 0x693ec85e. Recompute it yourself with any
// keccak tool; the registry source is itself cloneable from the canister
// (repo "registry") and attested in the same registry it serves.
//
// The registry stores one entry per key STRING, and the canister writes two
// kinds of record with incompatible bundleHash semantics: a deploy-artifact
// record under "<repo>" (sha256 of decoded contract bytecode) and a served-site
// record under "<repo>#site" (sha256 of the served bytes). --record picks one;
// the default resolves it (see resolveRecord below) so a repo that has only one
// of them just works, and a repo that has both is never checked against the
// wrong one.
//
// Usage:
//   node tools/verify.mjs <repo> <path> [--contract 0x...]
//     [--record auto|site|deploy]
//     [--canister umobs-yiaaa-aaaab-agyrq-cai]   ic-git, the registry's publisher
//     [--git 34koz-jyaaa-aaaab-ahejq-cai]        the git canister, as the core pins it
//     [--host <one of the two>]                  read the site from this one only
//     [--registry 0xa1362DAda583c56a395D305a8C7A458E0B62A209]
//     [--rpc https://ethereum-sepolia-rpc.publicnode.com]
//     [--chain 11155111]                         the chain the registry is on (Sepolia)
//
// The defaults are the core's (core/verifier.js DEFAULTS: canister, git,
// registry, rpc, chainId), written out here so the tool stays one file
// with no dependency; tools/loader-test.mjs fails when one differs. The
// reference scan of check E is the core's too, between the two "shared"
// lines below: `node tools/sync-core.mjs` writes it, so it is edited in
// core/verifier.js and never here.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const GET_SELECTOR = "693ec85e"; // keccak256("get(string)")[..4]
const SITE_SUFFIX = "#site"; // must match crates/types/src/keys.rs (its tests check)

const args = process.argv.slice(2);
const positional = [];
const opts = {
  canister: "umobs-yiaaa-aaaab-agyrq-cai", // ic-git, the authority: the registry's publisher
  git: "34koz-jyaaa-aaaab-ahejq-cai", // the git canister (core/verifier.js DEFAULTS.git)
  host: null, // the one canister to read the site from; null: where ic-git's URL leads
  registry: "0xa1362DAda583c56a395D305a8C7A458E0B62A209",
  rpc: "https://ethereum-sepolia-rpc.publicnode.com",
  chain: "11155111", // the chain the registry is on (core/verifier.js DEFAULTS.chainId): Sepolia
  contract: null,
  record: "auto",
};
for (let i = 0; i < args.length; i++) {
  if (args[i].startsWith("--")) {
    const value = args[++i];
    if (value === undefined || value.startsWith("--")) {
      console.error(`${args[i - 1]} needs a value`);
      process.exit(2);
    }
    opts[args[i - 1].slice(2)] = value;
  } else {
    positional.push(args[i]);
  }
}
const [repo, path] = positional;
if (!repo || !path) {
  console.error("usage: verify.mjs <repo> <path> [--contract 0x...] [--record auto|site|deploy] [--canister id] [--git id] [--host id] [--registry 0x...] [--rpc url] [--chain id]");
  process.exit(2);
}
if (!["auto", "site", "deploy"].includes(opts.record)) {
  console.error(`--record must be auto, site, or deploy (got "${opts.record}")`);
  process.exit(2);
}
if (!/^[1-9][0-9]{0,15}$/.test(opts.chain)) {
  console.error(`--chain must be a chain id, in decimal (got "${opts.chain}")`);
  process.exit(2);
}
if (opts.host && opts.host !== opts.canister && opts.host !== opts.git) {
  console.error(`--host must be ic-git (${opts.canister}) or the git canister (${opts.git}); ${opts.host} is neither`);
  process.exit(2);
}
// A canister's raw gateway host, and the canister a raw gateway URL is
// served by (null when it is no such URL). The pattern is the core's
// (core/verifier.js hostOf; tools/loader-test.mjs holds the two to each
// other), so what the core takes for an ic-git host, this does too.
const gatewayOf = (id) => `https://${id}.raw.icp0.io`;
const hostOf = (href) => {
  try {
    const m = /^([a-z0-9-]+)\.raw\.icp0\.io$/.exec(new URL(href).hostname);
    return m ? m[1] : null;
  } catch {
    return null;
  }
};
const whose = (id) => (id === opts.canister ? "ic-git" : "the git canister");

// What the tool prints comes in part from the network: a response's
// headers and address, the RPC's answer, git's output of what a server
// said. Printed as it is, a control character there (an escape sequence)
// could rewrite what the terminal shows -- a FAIL repainted as VERIFIED --
// and a direction override could reorder it. Each is shown as an escape
// instead.
const shown = (s) => String(s).replace(/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
  (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
// A commit as git names one. Only a commit in this form is given to git,
// so nothing the network says can be taken for an option there
// (`--output=<file>` writes a file).
const COMMIT = /^[0-9a-f]{40}$/;
// A path in a tree as the canister names one: segments, none empty, none
// `.` or `..`, and no NUL. The served X-Ic-Git-Path is the network's; any
// other form is no file's.
const plainPath = (p) => p !== "" && !p.includes("\0") && p.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
// git as the tool runs it: no credential helper and no prompt, so a host
// that answers 401 gets nothing the user stored or would type, and the
// tool never waits on /dev/tty; and its output kept, never passed to the
// terminal (it names the served path, and a clone's says what the server
// said). A failure shows its first line, escaped.
const git = (argv, max = 64 * 1024 * 1024) => execFileSync("git", ["-c", "credential.helper=", "-c", "core.askPass=", ...argv], {
  env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_ASKPASS: "", SSH_ASKPASS: "" },
  stdio: ["ignore", "pipe", "pipe"],
  maxBuffer: max,
});

let failures = 0;
const report = (ok, label, detail) => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${shown(label)}${detail ? ` -- ${shown(detail)}` : ""}`);
  if (!ok) failures++;
};
const summary = () => console.log(failures === 0 ? "\nVERIFIED" : `\nNOT VERIFIED (${failures} failing check${failures === 1 ? "" : "s"})`);
// A check nothing after it can be made without: reported, summed up, and
// the end.
const fail = (label, detail) => {
  report(false, label, detail);
  summary();
  process.exit(1);
};
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

// --- entrypoint reference scan (check E) -------------------------------------
// Port of crates/git/src/site.rs::unverifiable_subresource; the two must
// track each other. Returns a reason string when the entrypoint names a
// subresource the browser will not enforce, else null. Same bias as the
// canister: every ambiguity refuses, because a false refusal costs one edit
// and a false accept reports "verified" over swappable code.

// === shared: unverifiableSubresource ===
// This block is the core's (core/verifier.js); tools/verify.mjs carries a
// byte-identical copy, which `node tools/sync-core.mjs` writes and whose
// --check fails when the two differ. Edits go to the core.
const isWs = (c) => " \t\n\r\f".includes(c); // Rust is_ascii_whitespace

// Where a tag name starting at `from` ends as the tokenizer reads it: at
// whitespace, `/` or `>` (`<a"b='>` is one tag; `<script-x>` is no script).
function tagNameEnd(hay, from) {
  let e = from;
  while (e < hay.length && !isWs(hay[e]) && hay[e] !== "/" && hay[e] !== ">") e++;
  return e;
}

// Where a comment opened at `lt` ends (the offset just past it), as the
// browser's tokenizer ends it: an empty comment (the opener followed by `>`
// or `->`) at once, else the first `-->` or `--!>`. -1: it runs to the end,
// and nothing after is markup.
//
// The comment opener is written "\x3c!--" throughout this block, never
// literally: the block also runs inside the loader's <script>, where a
// literal one puts the HTML parser in the script-escaped state, and a later
// "<script" in this code then keeps the element's real end tag from ending
// it -- the page fails to parse (tools/loader-test.mjs checks this).
function commentEnd(hay, lt) {
  if (hay.startsWith("\x3c!-->", lt)) return lt + 5;
  if (hay.startsWith("\x3c!--->", lt)) return lt + 6;
  const ends = [["-->", 3], ["--!>", 4]]
    .map(([m, n]) => { const p = hay.indexOf(m, lt + 4); return p === -1 ? -1 : p + n; })
    .filter((e) => e !== -1);
  return ends.length ? Math.min(...ends) : -1;
}

// Offset of the end tag closing raw-text element `tag`: the first `</tag`
// followed by whitespace, `/` or `>`. -1 when there is none.
function rawTextEnd(hay, from, tag) {
  const close = "</" + tag;
  for (let at = from; ; ) {
    const p = hay.indexOf(close, at);
    if (p === -1) return -1;
    const c = hay[p + close.length];
    if (c === undefined) return -1;
    if (isWs(c) || c === "/" || c === ">") return p;
    at = p + close.length;
  }
}

// The tokens of an integrity value the browser will enforce, as the CSP
// sources that pin them: sha256/384/512 + base64, options after `?` dropped.
// The SRI spec makes the browser IGNORE metadata that parses to an empty
// set -- the resource then loads with no check at all -- so presence alone
// proves nothing, and a token counts only if the browser's grammar would
// KEEP it: padding is trailing only, two at most, never the whole value
// (`sha384-====` is discarded). Like the canister's integrity_enforceable,
// a strict subset of that grammar -- a token discarded here that the browser
// keeps costs one edit -- and `value` is the attribute as the page wrote
// it, never lowercased: Chrome and Firefox both discard an algorithm in any
// other case, so `SHA384-...` loads unchecked.
const integritySources = (value) =>
  value.split(/[ \t\n\r\f]+/).flatMap((tok) => {
    const m = /^(sha(?:256|384|512)-[a-zA-Z0-9+/]+={0,2})(?:\?.*)?$/.exec(tok);
    return m ? ["'" + m[1] + "'"] : [];
  });

// Whether URL attribute `name` runs script when followed: a `javascript:`
// URL, which the pinned policy refuses. The browser decodes character
// references and drops tabs, newlines, and leading spaces and controls
// before reading the scheme; a reference before the first `/`, `?` or `#`
// could spell one, so it is refused rather than decoded. Port of the
// canister's script_url.
function scriptUrl(tag, name, value) {
  const m = /[/?#]/.exec(value);
  const head = m ? m.index : value.length;
  if (value.slice(0, head).includes("&")) {
    return `<${tag} ${name}=...> holds a character reference where a URL scheme could be`;
  }
  const cleaned = value.replace(/[\t\n\r]/g, "").replace(/^[\x00-\x20]+/, "");
  if (cleaned.startsWith("javascript:")) {
    return `<${tag} ${name}="javascript:..."> runs script from a URL, which the pinned policy refuses`;
  }
  return null;
}

// Why inline style text `css` (lowercased) cannot be pinned, or null: an
// `@import` loads a stylesheet no hash admits. CSS decodes an escape inside
// an at-rule's name and this scanner does not, so a name holding one is
// refused rather than compared wrong; an `@` that is itself escaped (as in
// a selector) starts no at-rule. Port of the canister's style_import.
function styleImport(css) {
  if (css.includes("@import")) {
    return "<style> holds an @import, which the pinned policy refuses; inline what it imports";
  }
  if (/(?:^|[^\\])@[a-z0-9_-]*\\/.test(css)) {
    return "<style> holds an at-rule whose name is escaped, where an @import could be; write it plainly";
  }
  return null;
}

// Start tags that end an <svg> or <math> (the HTML parser's list; `font`
// only with some attributes there, always here), and the elements inside
// one whose content is parsed as HTML.
const BREAKOUT = ("b big blockquote body br center code dd div dl dt em embed font h1 h2 h3 h4 h5 h6 head hr i img li listing "
  + "menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var").split(" ");
const INTEGRATION = ["foreignobject", "desc", "title", "mi", "mo", "mn", "ms", "mtext", "annotation-xml"];
// Elements whose body the parser reads as text, to their end tag.
const RAW_TEXT = ["script", "style", "textarea", "title", "xmp", "noembed", "noframes", "noscript"];
const JS_TYPES = ("application/ecmascript application/javascript application/x-ecmascript application/x-javascript "
  + "text/ecmascript text/javascript text/javascript1.0 text/javascript1.1 text/javascript1.2 text/javascript1.3 "
  + "text/javascript1.4 text/javascript1.5 text/jscript text/livescript text/x-ecmascript text/x-javascript").split(" ");

// What the browser makes of a <script> with these attributes ("prepare the
// script element"): "classic", "module", "importmap" or "speculationrules",
// or null for one it does nothing with -- a data block, a nomodule script,
// a handler for another event. `get` returns an attribute's lowercased
// value. Port of the canister's script_kind.
function scriptKind(get) {
  const strip = (s) => s.replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, "");
  const type = get("type") !== undefined ? (get("type") === "" ? "text/javascript" : strip(get("type")))
    : get("language") ? "text/" + get("language")
    : "text/javascript";
  if (["module", "importmap", "speculationrules"].includes(type)) return type;
  if (!JS_TYPES.includes(type) || get("nomodule") !== undefined) return null;
  if (get("for") !== undefined && get("event") !== undefined
    && !(strip(get("for")) === "window" && ["onload", "onload()"].includes(strip(get("event"))))) return null;
  return "classic";
}

// Reads a page as the browser's HTML parser will, tag by tag. Returns
// { why }: why its hash would not prove the page, or why the extensions'
// pinned policy could not run it. Else { why: null, scripts, styles, open }:
// what that policy pins -- each a CSP source, or { text } to pin by hash --
// and whether the page ends inside an <svg>, <math> or <select>. One walk
// decides both, so a page check E accepts is a page derivePolicy pins.
// Port of the canister's read_page, which has the reasoning; the two must
// refuse the same pages.
function readPage(page) {
  // The parser turns CRLF and CR into LF before a script's text exists,
  // and the text is what a hash pins.
  const text = page.replace(/\r\n?/g, "\n");
  // ASCII-only lowercasing, mirroring the canister's to_ascii_lowercase.
  const hay = text.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const scripts = [], styles = [], maps = [];
  const lost = (where) => ({ why: `cannot follow the page after ${where}: how the browser parses from there is ambiguous` });

  // Tokenize one tag's attributes the way the browser does: a new attribute
  // may begin after whitespace, `/`, or a closing quote; quotes delimit a
  // value only immediately after `=`; an unquoted value ends at whitespace
  // or `>`. First occurrence of a name wins, and a value is kept as where
  // it lies. Self-closing as the tokenizer has it: a `/` right before the
  // `>`, outside an unquoted value. Returns {attrs, end, selfClosing}, or
  // null when the tag never closes.
  const parseTag = (from) => {
    const attrs = new Map();
    for (let i = from; ; ) {
      let slash = false;
      while (i < hay.length && (isWs(hay[i]) || hay[i] === "/")) slash = hay[i++] === "/";
      if (i >= hay.length) return null;
      if (hay[i] === ">") return { attrs, end: i, selfClosing: slash };
      const nameStart = i;
      if (hay[i] === "=") i++; // a leading `=` is part of the name
      while (i < hay.length && !isWs(hay[i]) && !"/=>".includes(hay[i])) i++;
      const attrName = hay.slice(nameStart, i);
      let j = i, value = [i, i];
      while (j < hay.length && isWs(hay[j])) j++;
      if (hay[j] === "=") {
        j++;
        while (j < hay.length && isWs(hay[j])) j++;
        if (j >= hay.length) return null;
        if (hay[j] === '"' || hay[j] === "'") {
          const ve = hay.indexOf(hay[j], j + 1);
          if (ve === -1) return null;
          value = [j + 1, ve];
          j = ve + 1;
        } else {
          const vs = j;
          while (j < hay.length && !isWs(hay[j]) && hay[j] !== ">") j++;
          value = [vs, j];
        }
        i = j;
      }
      if (!attrs.has(attrName)) attrs.set(attrName, value);
    }
  };

  // `foreign`: the elements open inside an <svg> or <math>, outermost
  // first, or null outside one. `select`: inside a <select>. `templates`:
  // how many <template>s are open.
  let foreign = null, select = false, templates = 0;
  for (let i = 0; ; ) {
    const lt = hay.indexOf("<", i);
    if (lt === -1) break;
    if (hay.startsWith("\x3c!--", lt)) {
      const end = commentEnd(hay, lt);
      if (end === -1) break;
      i = end;
      continue;
    }
    if (foreign && text.startsWith("<![CDATA[", lt)) {
      const end = hay.indexOf("]]>", lt);
      if (end === -1) break;
      i = end + 3;
      continue;
    }
    const c = hay[lt + 1] ?? "";
    if (!/[a-z]/.test(c)) {
      if (c === "/" && /[a-z]/.test(hay[lt + 2] ?? "")) {
        // An end tag, its attributes tokenized like a start tag's.
        const nameEnd = tagNameEnd(hay, lt + 2);
        const name = hay.slice(lt + 2, nameEnd);
        const t = parseTag(nameEnd);
        if (t === null) break;
        i = t.end + 1;
        if (foreign) {
          // It closes the nearest open element of its name; one that
          // matches none is handled by the HTML around the <svg>.
          const open = foreign.lastIndexOf(name);
          if (open === -1) return lost(`</${name}> inside <svg> or <math>`);
          foreign.length = open;
          if (!open) foreign = null;
        } else if (select) {
          if (name === "select") select = false;
          else if (name !== "option" && name !== "optgroup") return lost(`</${name}> inside <select>`);
        } else if (name === "template" && templates) {
          templates--;
        }
      } else if (c === "/" || c === "!" || c === "?") {
        // A doctype or bogus comment: it ends at its first `>`.
        const gt = hay.indexOf(">", lt + 1);
        if (gt === -1) break;
        i = gt + 1;
      } else {
        i = lt + 1; // a stray `<` is text
      }
      continue;
    }
    const nameEnd = tagNameEnd(hay, lt + 1);
    const name = hay.slice(lt + 1, nameEnd);
    const t = parseTag(nameEnd);
    if (t === null) return { why: `<${name}> tag is never closed` };
    i = t.end + 1;
    // An attribute's value: lowercased, or as the page wrote it.
    const get = (n) => { const r = t.attrs.get(n); return r && hay.slice(r[0], r[1]); };
    const written = (n) => { const r = t.attrs.get(n); return r ? text.slice(r[0], r[1]) : ""; };
    // The browser decodes character references in values; this scanner does
    // not, so a keyword value hiding one is refused, not compared wrong.
    const charRef = (an) =>
      (get(an) ?? "").includes("&")
        ? `<${name} ${an}=...> value holds a character reference this scanner does not decode`
        : null;

    // What the pinned policy refuses, on any element.
    for (const n of t.attrs.keys()) {
      if (n.length > 2 && n.startsWith("on")) {
        return { why: `<${name} ${n}=...> is an inline event handler, which the pinned policy refuses; attach it from a script` };
      }
    }
    if (get("style") !== undefined) {
      return { why: `<${name} style=...> is an inline style attribute, which the pinned policy refuses; move it into a <style>` };
    }
    for (const an of ["href", "xlink:href", "action", "formaction"]) {
      const why = get(an) === undefined ? null : scriptUrl(name, an, get(an));
      if (why) return { why };
    }
    if (["iframe", "frame", "frameset", "object", "embed"].includes(name)) {
      return { why: `<${name}> loads content SRI cannot cover; inline the content instead` };
    }
    if (name === "base" && get("href") !== undefined) {
      return { why: "<base href=...> relocates every relative URL on the page" };
    }
    if (name === "meta" && get("http-equiv") !== undefined) {
      if (charRef("http-equiv")) return { why: charRef("http-equiv") };
      if (get("http-equiv").trim() === "refresh") {
        return { why: "<meta http-equiv=refresh> navigates away from the attested page" };
      }
    }
    if (name === "link") {
      if (charRef("rel")) return { why: charRef("rel") };
      const rels = (get("rel") ?? "").split(/[ \t\n\r\f]+/);
      // The pinned policy pins styles by the hash of their text, and Chrome
      // takes no hash for an external stylesheet.
      if (get("href") !== undefined && rels.includes("stylesheet")) {
        return { why: "<link rel=stylesheet> is an external stylesheet, which the pinned policy refuses; inline it as a <style>" };
      }
      if (get("href") !== undefined && rels.includes("modulepreload")) {
        const pins = integritySources(written("integrity"));
        if (!pins.length) return { why: "<link rel=modulepreload> has no enforceable integrity=" };
        if (!foreign) scripts.push(...pins);
      }
    }

    if (foreign) {
      if (name === "script" || name === "style") {
        return { why: `<${name}> inside <svg> or <math> cannot be pinned: its text is markup there` };
      }
      if (BREAKOUT.includes(name)) return lost(`<${name}> inside <svg> or <math>`);
      if (t.selfClosing) continue;
      if (INTEGRATION.includes(name)) {
        // Its content is parsed as HTML; followed only while that is text.
        const next = hay.indexOf("<", i);
        if (next === -1) break;
        if (!hay.startsWith("</" + name, next) || tagNameEnd(hay, next + 2) !== next + 2 + name.length) {
          return lost(`markup in <${name}> inside <svg> or <math>`);
        }
      }
      foreign.push(name);
      continue;
    }
    if (select) {
      // Browsers agree on a select that holds only options; on anything
      // else in one, the old and the new select parsers differ.
      if (!["option", "optgroup", "hr"].includes(name)) return lost(`<${name}> inside <select>`);
      continue;
    }
    if (name === "svg" || name === "math") { if (!t.selfClosing) foreign = [name]; continue; }
    if (name === "select") { select = true; continue; }
    if (name === "plaintext") break; // the rest of the page is text
    if (name === "template") { templates++; continue; }
    // As the first element in a template, a <col> leaves its parser
    // ignoring every tag, the ones this would skip a body for among them.
    if (name === "col" && templates) return lost("<col> inside <template>");
    if (!RAW_TEXT.includes(name)) continue;

    // Raw text: the browser reads everything to the end tag as text.
    const end = rawTextEnd(hay, i, name);
    if (end === -1) return { why: `<${name}> is never closed` };
    const body = hay.slice(i, end);
    if (name === "script") {
      for (const an of ["type", "language", "for", "event"]) {
        if (charRef(an)) return { why: charRef(an) };
      }
      const kind = scriptKind(get);
      const pins = integritySources(written("integrity"));
      if (get("src") !== undefined) {
        // Asked of a data block too: a type misread as one would otherwise
        // load unchecked.
        if (!pins.length) {
          return { why: "<script src=...> has no enforceable integrity= (missing, empty, or not sha256/384/512-base64)" };
        }
      } else if (kind === "module") {
        return { why: "inline <script type=module> imports files SRI cannot cover; use a classic inline script or src= with integrity=" };
      }
      // Chrome loads the pages such rules name and runs their scripts, on
      // this origin and unasked (a prerender).
      if (kind === "speculationrules") {
        return { why: "<script type=speculationrules> has the browser load pages no record covers" };
      }
      // After a comment opener, a nested script start tag makes the parser
      // read past the first end tag (the double-escaped state).
      const esc = body.indexOf("\x3c!--");
      if (esc !== -1 && /<script[ \t\n\r\f\/>]/.test(body.slice(esc))) {
        return { why: "<script> holds a comment opener and then a script start tag: where it ends is ambiguous" };
      }
      if (kind !== null) {
        // A template's content is inert, unless the template declares a
        // shadow root; and which end tag closes one is not followed.
        if (templates) return { why: "<script> inside <template> cannot be pinned: whether it runs is ambiguous" };
        scripts.push(...(get("src") !== undefined ? pins : [{ text: text.slice(i, end) }]));
        // An inline import map's text, for derivePolicy to read the
        // integrity it gives. It decides nothing here: a page is accepted
        // or refused as the canister's read_page decides.
        if (kind === "importmap" && get("src") === undefined) maps.push(text.slice(i, end));
      }
    }
    if (name === "style") {
      const why = styleImport(body);
      if (why) return { why };
      styles.push({ text: text.slice(i, end) });
    }
    if (name === "noscript") {
      // With scripting off the body is markup: read it as a page of its
      // own. One that ends inside an element this follows, or in a comment,
      // would run on past the end tag, where this does not follow.
      const inner = readPage(text.slice(i, end));
      if (inner.why) return inner;
      if (inner.open) return { why: "<noscript> ends inside an <svg>, <math> or <select>" };
      const p = body.lastIndexOf("\x3c!--");
      if (p !== -1 && commentEnd(body, p) === -1) return { why: "<noscript> holds a comment that runs past its end" };
    }
    i = end;
  }
  return { why: null, scripts, styles, maps, open: foreign !== null || select };
}

function unverifiableSubresource(servedPath, body) {
  // Gate on the served file's NAME, case-insensitively; an extensionless
  // blob could be a page, so it is read rather than skipped.
  const name = servedPath.split("/").pop();
  const dot = name.lastIndexOf(".");
  const ext = dot === -1 ? null : name.slice(dot + 1).toLowerCase();
  if (ext === "svg" || ext === "xhtml") {
    return `a .${ext} entrypoint is XML, where a stylesheet instruction, a prefixed element or an entity can load code this scan (an HTML one) does not see; publish an .html page -- an <svg> can be inline in it`;
  }
  if (ext !== null && ext !== "html" && ext !== "htm") return null;
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return "entrypoint is not valid UTF-8, so its references cannot be read";
  }
  return readPage(text).why;
}

// === end shared ===

// ABI-encode get(string repo): selector, offset word, length word, padded data.
function encodeGet(repo) {
  const utf8 = Buffer.from(repo, "utf8");
  const pad = Buffer.alloc((32 - (utf8.length % 32)) % 32);
  const word = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
  return (
    "0x" +
    GET_SELECTOR +
    Buffer.concat([word(0x20), word(utf8.length), utf8, pad]).toString("hex")
  );
}

async function rpc(method, params) {
  // Its errors, which hold what the RPC answered, are printed: shown.
  try {
    const res = await fetch(opts.rpc, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const body = await res.json();
    if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`);
    return body.result;
  } catch (e) {
    throw new Error(shown(e.cause && e.cause.message ? `${e.message}: ${e.cause.message}` : e.message));
  }
}

// Decode get(string) -> (bytes20 commit, bytes32 bundleHash, uint64 updatedAt).
// An unwritten key returns three zero words rather than reverting, so an
// all-zero commit is the "no such record" signal; so is an empty answer
// (no contract there). Anything but those three words, as hex, is no
// answer of the registry's, and the tool stops: the commit read from it
// is given to git (check D).
function decodeGet(callRet) {
  if (typeof callRet !== "string" || !/^0x([0-9a-fA-F]{192})?$/.test(callRet)) {
    console.error(`registry: ${shown(opts.rpc)} answered eth_call with ${shown(JSON.stringify(callRet)).slice(0, 120)}, which is no record (three ABI words, as hex)`);
    process.exit(1);
  }
  const ret = callRet.slice(2).toLowerCase();
  // A bytes20 is left-aligned in its word and a uint64 right-aligned: the
  // rest of each is zero in any answer the registry gives.
  if (ret && (!/^0{24}$/.test(ret.slice(40, 64)) || !/^0{48}$/.test(ret.slice(128, 176)))) {
    console.error(`registry: ${shown(opts.rpc)} answered eth_call with words a bytes20 and a uint64 do not fill, which is no record`);
    process.exit(1);
  }
  return {
    commit: ret.slice(0, 40), // bytes20, left-aligned in word 0
    bundleHash: ret.slice(64, 128), // bytes32, word 1
    updatedAt: parseInt(ret.slice(128, 192), 16), // uint64, word 2
    present: !/^0*$/.test(ret.slice(0, 40)),
  };
}

// --- gather ------------------------------------------------------------------

// The two record keys, named once: the key that is read and the key that is
// reported must not be able to drift apart.
const keys = { site: repo + SITE_SUFFIX, deploy: repo };

// Both registry records and the served artifact are independent reads; fetch
// them concurrently. Reading both keys costs one extra eth_call and no extra
// wall clock, and is what lets --record auto tell a site-only repo from a
// deploy-only one.
const asked = opts.host || opts.canister;
// The repo and each path segment encoded, as the core encodes the repo: a
// `#`, `?` or `%` in a name is part of it, not of the request. The path is
// relative to the site's root, so a leading `/` is dropped: `/` names the
// root itself, `/site/<repo>/`, the one URL a site whose root is a single
// file has (the canister answers an empty component with a miss).
const sitePath = path.replace(/^\/+/, "");
// The endpoint's chain first, as the core asks it (core/verifier.js
// readRecord): a record read on another chain is no record, and an
// endpoint that is misconfigured, or lies, could answer for the registry
// from one. Until 2026-12 the tool never asked. An answer that is not a
// chain id, as hex, is no chain's.
{
  const said = await rpc("eth_chainId", []);
  const chain = typeof said === "string" && /^0x[0-9a-fA-F]+$/.test(said) ? parseInt(said, 16) : NaN;
  if (chain !== Number(opts.chain)) {
    console.error(`registry: ${shown(opts.rpc)} ${Number.isNaN(chain) ? `answered eth_chainId with ${shown(JSON.stringify(said)).slice(0, 120)}, which is no chain id` : `is on chain ${chain}`}, not on chain ${opts.chain}: no record is read through it`);
    process.exit(1);
  }
}
const siteUrl = `${gatewayOf(asked)}/site/${encodeURIComponent(repo)}/${sitePath.split("/").map(encodeURIComponent).join("/")}`;
const [siteRet, deployRet, servedRes] = await Promise.all([
  rpc("eth_call", [{ to: opts.registry, data: encodeGet(keys.site) }, "latest"]),
  rpc("eth_call", [{ to: opts.registry, data: encodeGet(keys.deploy) }, "latest"]),
  // Redirects followed: the cut sends ic-git's old URLs to the git canister.
  // A fetch that fails outright is a failed check S, not a crash.
  fetch(siteUrl).catch((e) => e),
]);
const records = { site: decodeGet(siteRet), deploy: decodeGet(deployRet) };

// S. Where the page came from, after any redirect: one of the two pinned
// ids, and the one asked for when --host named it. Every later check reads
// that host, so a page some other canister served is not checked at all:
// a record can match bytes a stranger copied, and that proves nothing.
// Judged before the status, so a stranger's 404 is named as a stranger's.
if (servedRes instanceof Error) fail("S: the page was served by an ic-git canister", `fetch ${siteUrl}: ${servedRes.cause?.message || servedRes.message}`);
const landed = servedRes.redirected ? hostOf(servedRes.url) : asked;
if (landed !== opts.canister && landed !== opts.git) {
  fail("S: the page was served by an ic-git canister", `it came from ${servedRes.url}, which is neither ic-git nor the git canister`);
}
if (opts.host && landed !== opts.host) {
  fail("S: the page was served by the host asked for", `${opts.host} redirected to ${servedRes.url}: it no longer serves the site`);
}
const gateway = gatewayOf(landed);

// What the canister actually served.
if (!servedRes.ok) {
  console.error(`fetch ${shown(servedRes.url || siteUrl)}: HTTP ${servedRes.status}${landed !== asked ? ` (${asked} redirected there)` : ""}`);
  process.exit(1);
}
const served = Buffer.from(await servedRes.arrayBuffer());

// A deploy record attests sha256 of the DECODED contract bytecode, so check B
// needs the hex form for that kind. This is a property of the record, never of
// the artifact: a site page whose entire content happens to be an even number
// of hex characters is still hashed raw by the publisher.
const servedText = served.toString("utf8").trim();
const hexBody = servedText.startsWith("0x") ? servedText.slice(2) : servedText;
const isHexText = /^[0-9a-fA-F]+$/.test(hexBody) && hexBody.length % 2 === 0;

function resolveRecord() {
  if (opts.record !== "auto") return opts.record;
  if (records.site.present && !records.deploy.present) return "site";
  if (records.deploy.present && !records.site.present) return "deploy";
  if (records.site.present && records.deploy.present) {
    // Both exist (a repo that deploys a contract AND serves a site). Guessing
    // from the artifact's shape gets a hex-looking site page wrong, and picking
    // whichever record happens to match would turn check B into "matches
    // something". Ask instead: only the caller knows which one they meant.
    console.error(`"${repo}" has both a site and a deploy record; pass --record site or --record deploy`);
    process.exit(2);
  }
  // Neither present. Pick by artifact form purely so the error below names the
  // key the caller most likely meant.
  return isHexText ? "deploy" : "site";
}
const kind = resolveRecord();
const recordKey = keys[kind];
const record = records[kind];
if (!record.present) {
  console.error(`no registry entry for key "${recordKey}" at ${opts.registry}`);
  const other = kind === "site" ? "deploy" : "site";
  if (records[other].present) {
    console.error(`(a ${other} record exists for this repo; try --record ${other})`);
  }
  process.exit(1);
}
const { commit: registryCommit, bundleHash: registryBundleHash, updatedAt } = record;
console.log(`registry: key "${recordKey}" (${kind} record)`);
console.log(`registry: commit ${registryCommit}`);
console.log(`registry: bundleHash ${registryBundleHash}`);
const when = new Date(updatedAt * 1000);
console.log(`registry: updatedAt ${Number.isNaN(when.getTime()) ? `${updatedAt} (no date)` : when.toISOString()}`);

const servedCommit = servedRes.headers.get("x-ic-git-commit") ?? "";
// Where the served bytes live in the commit tree (site root + index.html
// fallback applied by the canister); the git-clone check must use this, not
// the URL path. Fallback for canisters predating the header. The canister
// writes it as UTF-8, which fetch reads byte for byte as Latin-1: read back
// as UTF-8, it is the path as git names it.
const servedPath = servedRes.headers.has("x-ic-git-path")
  ? Buffer.from(servedRes.headers.get("x-ic-git-path"), "latin1").toString("utf8")
  : path;
console.log(`served: by ${whose(landed)} ${landed}, ${served.length} bytes, X-Ic-Git-Commit ${shown(servedCommit)}, tree path ${shown(servedPath)}`);

// --- checks ------------------------------------------------------------------

// S. Reported here; a page that failed it was refused above, unchecked.
report(true, `S: the page was served by ${whose(landed)}`, landed !== asked ? `${whose(asked)} ${asked} redirected there` : "");

// A. The served response claims exactly the attested commit.
const commitOk = servedCommit === registryCommit;
report(commitOk, "A: served commit == registry commit", commitOk ? "" : `served ${servedCommit || "(none)"}`);

// B. The artifact hashes to the attested bundleHash, hashed the way THIS
// record's publisher hashed it: the deploy-artifact record (Record::artifact)
// hashes the decoded contract bytecode, provenance::site_record hashes the served
// bytes exactly as delivered (both then write through
// evm::registry_publish_record).
// Choosing by the artifact's shape instead would mis-hash a site
// page that is all hex characters and report a correctly served page as
// unverified.
const wantsHex = kind === "deploy";
const hashed = wantsHex && isHexText ? Buffer.from(hexBody, "hex") : served;
const artifactHash = sha256(hashed);
const hashOk = artifactHash === registryBundleHash;
report(
  hashOk,
  `B: sha256(${wantsHex ? "hex-decoded" : "raw"} artifact) == registry bundleHash`,
  hashOk
    ? ""
    : wantsHex && !isHexText
      ? "a deploy record attests hex-decoded bytecode, but the served artifact is not hex text"
      : `artifact ${artifactHash}`
);

// C. Advisory: on-chain runtime code should be a trailing slice of the
// attested creation bytecode. Only a deploy record attests creation bytecode;
// against a site record `hashed` is page content, so comparing it would be
// meaningless rather than merely failing.
if (opts.contract && !wantsHex) {
  report(false, "C: --contract needs a deploy record", `resolved the ${kind} record; pass --record deploy`);
} else if (opts.contract) {
  const got = await rpc("eth_getCode", [opts.contract, "latest"]);
  // Hex bytes, or no code: anything else is no answer, and none.
  const code = typeof got === "string" && /^0x([0-9a-fA-F]{2})*$/.test(got) ? got.slice(2).toLowerCase() : "";
  const creation = hashed.toString("hex").toLowerCase();
  report(
    code.length > 0 && creation.endsWith(code),
    "C: eth_getCode(contract) is a trailing slice of the creation bytecode",
    code.length === 0 ? "no code at address" : ""
  );
}

// D. Independent re-derivation: clone the repo from the host that served the
// page and compare the blob at <commit>:<path> with what was served. The
// clone goes where the page came from, not where it was asked for: ic-git
// redirects a clone after the cut as it redirects the page, and git would
// follow, but a host that served the bytes must also hold the commit.
// What the network chose is given to git as no more than data:
//   - <commit> is the record's, never the served header's (check A compares
//     those): git would take a header that starts with "--" for an option.
//     It is 40 hex digits (decodeGet, and again here), and the clone must
//     name exactly that object for it: in a SHA-256 repository 40 hex
//     digits are no object's name, and git would take a ref so named.
//   - <path> is the served X-Ic-Git-Path, a plain path or refused, looked
//     up as a path in the commit's tree (ls-tree, literal pathspecs), the
//     one entry of that exact name and a blob: `git show <commit>:<path>`
//     would parse it as a revision, where `..` makes a range and `*` a
//     pathspec, and print some other object.
try {
  if (!COMMIT.test(registryCommit)) throw new Error(`the record's commit ${shown(registryCommit)} is not one git names`);
  if (!plainPath(servedPath)) throw new Error(`the served path ${shown(JSON.stringify(servedPath))} is no plain path in a tree`);
  git(["--version"]);
  const dir = mkdtempSync(join(tmpdir(), "icgit-verify-"));
  try {
    git(["clone", "--quiet", "--no-checkout", `${gateway}/${repo}.git`, dir]);
    const named = git(["-C", dir, "rev-parse", "--verify", "--quiet", `${registryCommit}^{commit}`]).toString().trim();
    if (named !== registryCommit) throw new Error(`the clone names ${shown(named)} for the record's commit, not that commit`);
    const entries = git(["--literal-pathspecs", "-C", dir, "ls-tree", "-z", "--full-tree", registryCommit, "--", servedPath])
      .toString("utf8").split("\0").filter(Boolean)
      .map((e) => /^([0-7]+) ([a-z]+) ([0-9a-f]{40})\t([\s\S]*)$/.exec(e))
      .filter((m) => m && m[4] === servedPath);
    if (entries.length !== 1 || entries[0][2] !== "blob") throw new Error(`the record's commit holds no file at ${shown(servedPath)}`);
    const blob = git(["-C", dir, "cat-file", "blob", entries[0][3]]);
    report(
      Buffer.compare(blob, served) === 0,
      "D: git clone reproduces the served bytes at the attested commit"
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
} catch (e) {
  report(false, "D: git clone reproduces the served bytes", e.message.split("\n")[0]);
}

// E. A matching hash proves the entrypoint, not the page. Only meaningful for
// a site record -- a deploy record's artifact is bytecode, not a page.
// The served path comes from a header the server writes, so its name only
// refuses, never excuses: the page is read as HTML whatever it is named,
// as the core reads it (core/verifier.js, check E), because a browser
// hands it to the HTML parser by its type, not its name. An XML name is
// the one exception, refused as at publish. One that is no plain path
// names nothing, and the page is not read as anything.
if (kind === "site") {
  const asRead = /\.(svg|xhtml)$/i.test(servedPath) ? servedPath : "index.html";
  const reason = plainPath(servedPath) ? unverifiableSubresource(asRead, served) : `the served path ${JSON.stringify(servedPath)} is no plain path in a tree, so what the page is cannot be read from it`;
  report(
    reason === null,
    "E: entrypoint references are enforceable (self-contained or SRI-pinned)",
    reason ?? ""
  );
}

summary();
process.exit(failures === 0 ? 0 : 1);
