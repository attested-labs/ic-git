// === core ===
// Verification with no DOM: Verifier.verify(options) -> result,
// Verifier.derivePolicy(bytes, url) -> the CSP that pins a verified page's
// scripts and styles (docs/EXTENSION.md), and
// Verifier.readCanisterState(canisterId, options) -> a canister's module
// hash and controllers out of a certificate the IC signed (docs/CERTIFIED.md),
// Verifier.readSiteHost(canisterId, options) -> whether a canister is a site
// host of the git canister, and which repo and commit it serves, from its
// certified state, the registry's record of the site host module, and its
// own certified answer (docs/LARGE_SITES.md,
// section 1), and Verifier.checkBackends(repo, options) -> which canisters
// a verified page may call, judged from those reads (docs/GOVERNANCE.md,
// section 4). verify({ siteHost }) checks a site where its site host
// serves it. The last three need core/bls12-381.js loaded first (a vendored verifier,
// tools/vendor-bls.mjs); without it a certificate is reported unverified,
// never trusted. Verifier.pageLead(text) -> where a page's leading
// comments and doctype end, as the walk reads them (the loader writes its
// policy there).
//
// The source of truth is core/verifier.js. loader/index.html carries it
// inline, byte-identical, because the loader must stay one file (its hash
// is its record); `node tools/sync-core.mjs` copies it in, and
// tools/loader-test.mjs fails when the two differ. It is a classic script,
// not a module, so the loader can inline it, an extension's background
// worker can importScripts it, and node can evaluate it. It also runs
// inside the loader's <script>, so its text must never hold the comment
// opener or a script end tag (see the scanner block below).
//
// It is also a package other projects carry a copy of (ic-vote vendors it
// whole): Verifier.VERSION names this text, and core/RELEASES lists every
// version with the sha256 of this file and of core/bls12-381.js, and what
// changed. A change here is a new version: tools/sync-core.mjs --check
// fails until VERSION and core/RELEASES say so (`--release`).
const Verifier = (() => {
  'use strict';
  const VERSION = '1.5.0';
  const te = new TextEncoder(), td = new TextDecoder();
  // The IC's DER wrapping of a 96-byte BLS12-381 G2 public key: a fixed
  // 37-byte prefix, the algorithm identifier, then the key.
  const DER_PREFIX = '308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100';
  const DEFAULTS = {
    canister: 'umobs-yiaaa-aaaab-agyrq-cai',
    registry: '0xa1362DAda583c56a395D305a8C7A458E0B62A209',
    chainId: 11155111, // Sepolia
    rpc: 'https://ethereum-sepolia-rpc.publicnode.com',
    icApi: 'https://icp-api.io',
    provider: null, // an EIP-1193 provider (window.ethereum), preferred for the registry read
    providerName: 'wallet', // how a read through it is reported
    providerOnly: false, // true: a provider that fails or is on another chain fails the read
    // The NNS root public key (DER, 133 bytes), the one key every mainnet
    // certificate chains to. Pinned: a reader that fetched it from the
    // network it is checking would prove nothing. /api/v2/status reports
    // the same bytes; tools/certified-test.mjs compares them.
    rootKey: DER_PREFIX
      + '814c0e6ec71fab583b08bd81373c255c3c371b2e84863c98a4f1e08b74235d14fb5d9c0cd546d9685f913a0c0b2cc534'
      + '1583bf4b4392e467db96d65b9bb4cb717112f8472e0d5a4d14505ffd7484b01291091c5f87b98883463f98091a0baaae',
    // How old a certificate may be before readCanisterState reports it
    // stale. Stale is a warning, not a failure: the certificate is still
    // the IC's word, only about an earlier moment.
    freshMs: 5 * 60_000,
    now: null, // Date.now() unless a test says otherwise
    // ic-git's governor (docs/GOVERNOR.md): its only controller since
    // 2026-12-09 (egbya before it, from 2026-11-29, and 7kkwl from
    // 2026-10-14), a canister with no controllers whose module is pinned
    // here as recorded in verified.json. Pinned rather than "any canister nobody controls": an
    // immutable controller is only as good as the code it runs. A
    // successor governor (a Handover vote) needs a new pin.
    governor: { id: 'kdnwp-tqaaa-aaaab-ahhaa-cai', module: 'a5e48260dc55535a076ea805e0e78cc6a1a35ddb58706ffe99422bc4ff70367c' },
    // The git canister (docs/CANISTER_SPLIT.md): after the cut it serves
    // the sites and holds the objects, and `canister` above keeps the
    // rest -- the registry's publisher, the app canisters' controller,
    // the repo records of /api. Until then `canister` serves the sites
    // too, and after it answers their old URLs with a redirect here; the
    // two ids are the only hosts a site is read from.
    git: '34koz-jyaaa-aaaab-ahejq-cai',
    // The git canister's governor, pinned as `governor` is: a second
    // instance of the same module, the git canister's only controller
    // since 2026-12-09 (eba6u before it, from 2026-11-29, and 3hps4 from
    // split step 15, 2026-11-16), with no controllers of its own;
    // recorded in verified.json under git_canister.governor.
    gitGovernor: { id: 'b53er-iyaaa-aaaab-ahg7q-cai', module: 'a5e48260dc55535a076ea805e0e78cc6a1a35ddb58706ffe99422bc4ff70367c' },
    // The domains a site is served at as a whole origin (docs/TENANCY.md,
    // "Custom domains"), each with the repo whose site the git canister
    // serves there: pinned as the ids are, since whoever holds a domain's
    // DNS can serve anything at it. An extension takes a listed domain's
    // entrypoint for that site's, and checks it, and what the tab shows
    // comes from the git canister's own host, never from the domain. A
    // domain set on a site later is checked once it is listed here and a
    // package carries it.
    domains: { 'ic-git.com': 'ic-git' },
  };
  const GET_SELECTOR = '693ec85e'; // keccak256("get(string)")[..4], as in tools/verify.mjs
  const SITE_SUFFIX = '#site'; // provenance.rs::SITE_KEY_SUFFIX
  const APP_SUFFIX = '#app'; // provenance.rs::APP_KEY_SUFFIX: (commit, sha256 of the installed module)
  const CANISTER_KEY = 'ic-git#canister'; // provenance.rs::CANISTER_KEY: what ic-git itself runs
  const GIT_KEY = 'ic-git#git'; // keys.rs::GIT_CANISTER_KEY: what the git canister runs
  const SITE_HOST_KEY = 'ic-git#site-host'; // keys.rs::SITE_HOST_KEY: the module the git canister installs in a site host
  const WELL_KNOWN = '/.well-known/ic-git-site'; // ic_git_serve::host::WELL_KNOWN: what a site host says it serves
  // The NNS root canister: the one controller of the system canisters a page
  // may call (the ledgers, the cycles minting canister).
  const NNS_ROOT = 'r7inp-6aaaa-aaaaa-aaabq-cai';
  const SYSTEM = {
    'ryjl3-tyaaa-aaaaa-aaaba-cai': 'the ICP ledger',
    'um5iw-rqaaa-aaaaq-qaaba-cai': 'the cycles ledger',
    'rkp4c-7iaaa-aaaaa-aaaca-cai': 'the cycles minting canister',
  };
  const TIMEOUT_MS = 15_000;

  const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  const digest = async (alg, b) => hex(new Uint8Array(await crypto.subtle.digest(alg, b)));
  const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// === shared: unverifiableSubresource ===
// loader/index.html carries a byte-identical copy of this block
// (tools/loader-test.mjs checks it); edit both or neither.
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

  // --- registry: get(string) -> (bytes20 commit, bytes32 bundleHash, uint64 updatedAt)
  function encodeGet(key) {
    const u = te.encode(key), word = n => n.toString(16).padStart(64, '0');
    return '0x' + GET_SELECTOR + word(32) + word(u.length) + hex(u).padEnd(Math.ceil(u.length / 32) * 64, '0');
  }
  // An unwritten key returns zero words rather than reverting.
  function decodeGet(ret) {
    const r = (ret || '').replace(/^0x/, '');
    if (r.length < 192) return { present: false };
    return {
      present: !/^0+$/.test(r.slice(0, 40)),
      commit: r.slice(0, 40),
      bundleHash: r.slice(64, 128),
      updatedAt: parseInt(r.slice(128, 192), 16),
    };
  }
  async function rpc(o, method, params) {
    const r = await o.fetch(o.rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(TIMEOUT_MS) });
    const body = await r.json();
    if (body.error) throw new Error(method + ': ' + (body.error.message || JSON.stringify(body.error)));
    return body.result;
  }
  // The wallet's provider first: then the record is read through the node
  // the user chose. It needs no account access, only eth_call.
  async function readRecord(o, key) {
    const params = [{ to: o.registry, data: encodeGet(key) }, 'latest'];
    let note = o.provider ? '' : 'no wallet on this page';
    if (o.provider) {
      try {
        const chain = parseInt(await o.provider.request({ method: 'eth_chainId' }), 16);
        if (chain === o.chainId) return { ret: await o.provider.request({ method: 'eth_call', params }), via: o.providerName };
        note = o.providerName + ' is on chain ' + chain + ', not ' + o.chainId;
      } catch (e) {
        note = o.providerName + ' read failed: ' + (e.message || e);
      }
      // The extension reads through two endpoints that must agree; falling
      // back to one would quietly drop that requirement.
      if (o.providerOnly) throw new Error(note);
    }
    // The endpoint's chain, as the wallet's is checked above: a record read
    // on another chain is no record. Asked once per endpoint.
    const chain = await chainOf(o);
    if (chain !== o.chainId) throw new Error(new URL(o.rpc).host + ' is on chain ' + chain + ', not ' + o.chainId);
    return { ret: await rpc(o, 'eth_call', params), via: new URL(o.rpc).host, note };
  }
  const CHAINS = new Map();
  function chainOf(o) {
    if (!CHAINS.has(o.rpc)) {
      const p = rpc(o, 'eth_chainId', []).then(c => parseInt(c, 16));
      CHAINS.set(o.rpc, p);
      p.catch(() => CHAINS.delete(o.rpc));
    }
    return CHAINS.get(o.rpc);
  }

  // --- IC: anonymous queries. Replies are one replica's unsigned word, which
  // is enough here: every object read is checked against its own hash.
  const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
  const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc32 = b => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  function principalBytes(text) {
    let bits = 0, val = 0; const out = [];
    for (const ch of text.toLowerCase().replace(/-/g, '')) {
      const i = B32.indexOf(ch); if (i < 0) throw new Error('bad canister id: ' + text);
      val = (val << 5) | i; bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
    }
    const b = Uint8Array.from(out.slice(4));
    if (out.length <= 4 || ((out[0] << 24) | (out[1] << 16) | (out[2] << 8) | out[3]) >>> 0 !== crc32(b)) throw new Error('bad canister id checksum: ' + text);
    return b;
  }
  function principalText(bytes) {
    const c = crc32(bytes), all = Uint8Array.of(c >>> 24, (c >>> 16) & 255, (c >>> 8) & 255, c & 255, ...bytes);
    let bits = 0, val = 0, s = '';
    for (const b of all) { val = ((val << 8) | b) >>> 0; bits += 8; while (bits >= 5) { s += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
    if (bits) s += B32[(val << (5 - bits)) & 31];
    return s.match(/.{1,5}/g).join('-');
  }
  const uleb = n => { const o = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; o.push(b); } while (n); return o; };
  const textArg = s => { const u = te.encode(s); return Uint8Array.from([...te.encode('DIDL'), 0, 1, 0x71, ...uleb(u.length), ...u]); };
  // A Candid field's id: the hash of its name.
  const idlHash = s => { let h = 0; for (const c of te.encode(s)) h = (Math.imul(h, 223) + c) >>> 0; return h; };
  // The argument of http_request for a GET of `url` with no headers or
  // body: record { method : text; url : text; headers : vec record { text;
  // text }; body : blob }, its fields in id order.
  function httpGet(url) {
    const text = s => { const u = te.encode(s); return [...uleb(u.length), ...u]; };
    const fields = [['method', [0x71], text('GET')], ['url', [0x71], text(url)], ['headers', [2], [0]], ['body', [1], [0]]]
      .map(([name, type, value]) => ({ id: idlHash(name), type, value })).sort((a, b) => a.id - b.id);
    return Uint8Array.from([...te.encode('DIDL'), 4,
      0x6c, fields.length, ...fields.flatMap(f => [...uleb(f.id), ...f.type]), // 0: the record
      0x6d, 0x7b, // 1: vec nat8
      0x6d, 3, // 2: vec of 3
      0x6c, 2, 0, 0x71, 1, 0x71, // 3: record { text; text }
      1, 0, ...fields.flatMap(f => f.value)]);
  }
  // Candid replies: opt, vec, record and variant over text, nat8, nat16,
  // nat and bool -- what get_object, get_site and http_request return -- with
  // func types in the table so long as no value of one is read (an
  // HttpResponse's streaming strategy, absent here). A record decodes to
  // its field values in id order, with `ids` naming each (field() reads one
  // by name); a variant to { index, value }.
  function candid(b) {
    if (td.decode(b.subarray(0, 4)) !== 'DIDL') throw new Error('reply is not candid');
    let p = 4;
    const leb = signed => { let r = 0, s = 0, x; do { x = b[p++]; r += (x & 0x7f) * 2 ** s; s += 7; } while (x & 0x80); return signed && x & 0x40 ? r - 2 ** s : r; };
    const table = [];
    for (let n = leb(); n--;) {
      const op = leb(true);
      if (op === -18 || op === -19) table.push({ op, of: leb(true) });
      else if (op === -20 || op === -21) { const f = []; for (let m = leb(); m--;) f.push([leb(), leb(true)]); table.push({ op, f }); }
      else if (op === -22) {
        // func: its argument and result types, then its annotations.
        for (let k = 0; k < 2; k++) for (let m = leb(); m--;) leb(true);
        const notes = leb();
        p += notes;
        table.push({ op });
      } else throw new Error('candid: unsupported type ' + op);
    }
    const types = []; for (let n = leb(); n--;) types.push(leb(true));
    const val = t => {
      if (t === -15) { const l = leb(), s = td.decode(b.subarray(p, p + l)); p += l; return s; }
      if (t === -5) return b[p++];
      if (t === -6) { const v = b[p] | (b[p + 1] << 8); p += 2; return v; }
      if (t === -3) return leb();
      if (t === -2) { const v = b[p++]; if (v > 1) throw new Error('candid: bad bool'); return v === 1; }
      const e = table[t];
      if (e && e.op === -18) return b[p++] ? val(e.of) : null;
      if (e && e.op === -19) { const l = leb(); if (e.of === -5) { const r = b.slice(p, p + l); p += l; return r; } return Array.from({ length: l }, () => val(e.of)); }
      if (e && e.op === -20) { const r = e.f.map(([, ft]) => val(ft)); r.ids = e.f.map(([id]) => id); return r; }
      if (e && e.op === -21) { const i = leb(); if (i >= e.f.length) throw new Error('candid: bad variant'); return { index: i, value: val(e.f[i][1]) }; }
      throw new Error('candid: cannot read type ' + t);
    };
    return types.map(val);
  }
  const field = (rec, name) => {
    const i = Array.isArray(rec) && rec.ids ? rec.ids.indexOf(idlHash(name)) : -1;
    if (i < 0) throw new Error('candid: no field ' + name);
    return rec[i];
  };
  function cborEnc(v) {
    const out = [0xd9, 0xd9, 0xf7];
    const head = (mt, n) => { n = BigInt(n); if (n < 24n) out.push((mt << 5) | Number(n)); else { const w = n < 256n ? 1 : n < 65536n ? 2 : n < 4294967296n ? 4 : 8; out.push((mt << 5) | { 1: 24, 2: 25, 4: 26, 8: 27 }[w]); for (let i = w - 1; i >= 0; i--) out.push(Number((n >> BigInt(8 * i)) & 255n)); } };
    const item = v => {
      if (typeof v === 'bigint' || typeof v === 'number') head(0, v);
      else if (typeof v === 'string') { const u = te.encode(v); head(3, u.length); out.push(...u); }
      else if (v instanceof Uint8Array) { head(2, v.length); out.push(...v); }
      else if (Array.isArray(v)) { head(4, v.length); for (const x of v) item(x); }
      else { const k = Object.keys(v); head(5, k.length); for (const x of k) { item(x); item(v[x]); } }
    };
    item(v);
    return Uint8Array.from(out);
  }
  function cbor(b) {
    let p = 0;
    const item = () => {
      const ib = b[p++], mt = ib >> 5, ai = ib & 31;
      let n = ai;
      if (ai >= 24 && ai <= 27) { n = 0; for (let i = 0; i < 2 ** (ai - 24); i++) n = n * 256 + b[p++]; }
      else if (ai === 31 && (mt === 4 || mt === 5)) n = Infinity; // indefinite: runs to the 0xff break
      else if (ai > 27) throw new Error('cbor: unsupported length');
      const more = i => n === Infinity ? (b[p] === 0xff ? (p++, false) : true) : i < n;
      if (mt === 0) return n;
      if (mt === 1) return -1 - n;
      if (mt === 2) { const r = b.slice(p, p + n); p += n; return r; }
      if (mt === 3) { const s = td.decode(b.subarray(p, p + n)); p += n; return s; }
      if (mt === 4) { const a = []; for (let i = 0; more(i); i++) a.push(item()); return a; }
      if (mt === 5) { const o = {}; for (let i = 0; more(i); i++) { const k = item(); o[k] = item(); } return o; }
      if (mt === 6) return item();
      if (mt === 7) return ai === 21 ? true : ai === 20 ? false : null;
    };
    return item();
  }
  // Asked of the canister that serves the site (`host`, set by verify), or
  // of `id`. `arg` is text, or a Candid argument already encoded.
  async function query(o, method, arg, id = o.host || o.canister) {
    const content = { request_type: 'query', sender: Uint8Array.of(4), canister_id: principalBytes(id), method_name: method, arg: typeof arg === 'string' ? textArg(arg) : arg, ingress_expiry: BigInt(Date.now() + 240_000) * 1_000_000n };
    const r = await o.fetch(o.icApi + '/api/v2/canister/' + id + '/query', { method: 'POST', headers: { 'content-type': 'application/cbor' }, body: cborEnc({ content }), signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!r.ok) throw new Error(method + ': HTTP ' + r.status);
    const res = cbor(new Uint8Array(await r.arrayBuffer()));
    if (res.status !== 'replied') throw new Error(method + ': ' + (res.reject_message || res.status));
    return candid(res.reply.arg);
  }

  // --- certified reads: a canister's module hash and controllers, out of a
  // state certificate (docs/CERTIFIED.md). Unlike the queries above, whose
  // replies are checked against hashes the caller already holds, these values
  // are the IC's own word and nothing else vouches for them, so the
  // certificate's signature chain is what is checked: the subnet's key signs
  // the state root, and the NNS root key (pinned) signs the subnet's key.
  const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
  const sha256 = async b => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
  const sep = s => concat(Uint8Array.of(s.length), te.encode(s));
  const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
  const unleb = b => { let r = 0n, s = 0n; for (const x of b) { r |= BigInt(x & 0x7f) << s; s += 7n; if (!(x & 0x80)) break; } return r; };
  // A hash tree as CBOR gives it: [0] empty, [1,l,r] fork, [2,label,sub]
  // labeled, [3,leaf], [4,hash] pruned. Its root hash is what is signed.
  // Only that shape is taken: labels and leaves are byte strings, a pruned
  // hash is 32 bytes, and no node has an element more or less. Anything
  // else could hash as one thing and be read as another (an array hashes
  // as its elements taken mod 256, and compares element by element), so a
  // tree is refused whole, before any of it is read, unless every node is
  // the spec's. Hashing it is the only way into a tree: lookup reads one
  // only after the signature over this hash has held.
  const isBytes = x => x instanceof Uint8Array;
  async function treeHash(t) {
    const malformed = () => { throw new Error('certificate: malformed hash tree'); };
    if (!Array.isArray(t)) malformed();
    const [tag, a, b] = t;
    if (tag === 0 && t.length === 1) return sha256(sep('ic-hashtree-empty'));
    if (tag === 1 && t.length === 3) return sha256(concat(sep('ic-hashtree-fork'), await treeHash(a), await treeHash(b)));
    if (tag === 2 && t.length === 3 && isBytes(a)) return sha256(concat(sep('ic-hashtree-labeled'), a, await treeHash(b)));
    if (tag === 3 && t.length === 2 && isBytes(a)) return sha256(concat(sep('ic-hashtree-leaf'), a));
    if (tag === 4 && t.length === 2 && isBytes(a) && a.length === 32) return a;
    malformed();
  }
  // Byte strings only: a label, a path segment, a range bound.
  const cmpBytes = (a, b) => {
    if (!isBytes(a) || !isBytes(b)) throw new Error('certificate: compared something that is not a byte string');
    const n = Math.min(a.length, b.length); for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i]; return a.length - b.length;
  };
  // Lookup as the interface spec defines it: `found` with the leaf, `absent`
  // when the labels at some level show the path is not in the state, or
  // `unknown` when a pruned subtree hides whether it is. The three are not
  // the same answer: a missing module hash means no module is installed
  // only when the tree says so, not when it says nothing. Labels at a level
  // are sorted, and a reply prunes the siblings it was not asked for, so
  // absence is proved by the neighbours: the label falls before the first
  // labeled node, after the last, or between two adjacent ones. Anywhere
  // else a pruned node could be hiding it.
  function lookup(tree, path) {
    const flat = t => t[0] === 0 ? [] : t[0] === 1 ? [...flat(t[1]), ...flat(t[2])] : [t];
    const labeled = n => n !== undefined && n[0] === 2;
    let node = tree;
    for (const seg of path) {
      const label = typeof seg === 'string' ? te.encode(seg) : seg;
      const here = flat(node);
      const hit = here.find(n => labeled(n) && cmpBytes(n[1], label) === 0);
      if (hit) { node = hit[2]; continue; }
      const last = here[here.length - 1];
      let absent = here.length === 0
        || (labeled(here[0]) && cmpBytes(label, here[0][1]) < 0)
        || (labeled(last) && cmpBytes(last[1], label) < 0);
      for (let i = 0; !absent && i + 1 < here.length; i++) {
        absent = labeled(here[i]) && labeled(here[i + 1]) && cmpBytes(here[i][1], label) < 0 && cmpBytes(label, here[i + 1][1]) < 0;
      }
      return { status: absent ? 'absent' : 'unknown' };
    }
    // The path ends on a leaf, or it ends on something the tree does not
    // vouch for as a value: a pruned node, or a subtree. Neither is an
    // absence.
    return node[0] === 3 ? { status: 'found', value: node[1] } : { status: 'unknown' };
  }
  // The 96-byte G2 public key inside the IC's DER wrapping (DER_PREFIX).
  function blsKey(der) {
    if (der.length !== 133 || hex(der.subarray(0, 37)) !== DER_PREFIX) throw new Error('public key is not a DER-wrapped BLS12-381 G2 key');
    return der.subarray(37);
  }
  // Does `sig` (G1, 48 bytes) sign the state root under `key`? The message
  // is the domain-separated root. A signature that does not decode (not a
  // curve point) is a failed verification, not an error.
  async function signedRoot(tree, sig, key) {
    if (typeof NobleBls === 'undefined') throw new Error('BLS verifier not loaded (core/bls12-381.js)');
    if (!isBytes(sig)) throw new Error('certificate signature is not a byte string');
    const msg = concat(sep('ic-state-root'), await treeHash(tree));
    try { return NobleBls.shortSignatures.verify(sig, NobleBls.shortSignatures.hash(msg), key); } catch { return false; }
  }

  // The key that must have signed a certificate about canister `cid`. A
  // canister on an application subnet comes with a delegation: a
  // certificate signed by the root key that names the subnet's key and the
  // canister ranges it speaks for. One without (an NNS canister) is signed
  // by the root key itself. Either way the chain ends at the pinned key and
  // nowhere else. { key, subnet }, or it throws.
  async function delegatedKey(cert, cid, o) {
    let key = blsKey(unhex(o.rootKey)), subnet = null;
    if (cert.delegation) {
      const d = cert.delegation;
      if (!(d.subnet_id instanceof Uint8Array) || !(d.certificate instanceof Uint8Array)) throw new Error('delegation is malformed');
      const dc = cbor(d.certificate);
      if (dc.delegation) throw new Error('delegation certificate carries a delegation of its own, which the spec forbids');
      if (!await signedRoot(dc.tree, dc.signature, key)) throw new Error('delegation certificate is not signed by the NNS root key');
      const pk = lookup(dc.tree, ['subnet', d.subnet_id, 'public_key']);
      if (pk.status !== 'found') throw new Error('delegation certificate shows no public key for the subnet');
      const ranges = lookup(dc.tree, ['subnet', d.subnet_id, 'canister_ranges']);
      if (ranges.status !== 'found') throw new Error('delegation certificate shows no canister ranges for the subnet');
      const list = cbor(ranges.value);
      if (!Array.isArray(list) || !list.every(r => Array.isArray(r) && r.length === 2 && isBytes(r[0]) && isBytes(r[1]))) throw new Error('delegation certificate\'s canister ranges are not pairs of byte strings');
      const inRange = list.some(([lo, hi]) => cmpBytes(lo, cid) <= 0 && cmpBytes(cid, hi) <= 0);
      if (!inRange) throw new Error('the canister is outside the ranges the subnet is delegated');
      key = blsKey(pk.value);
      subnet = principalText(d.subnet_id);
    }
    return { key, subnet };
  }

  async function readCanisterState(canisterId, options) {
    const o = { ...DEFAULTS, ...options };
    o.fetch = o.fetch || globalThis.fetch.bind(globalThis);
    const now = o.now ?? Date.now();
    const checks = [];
    const check = (id, ok, label, detail) => { checks.push({ id, ok, label, detail: detail || '' }); return ok; };
    const out = { canister: canisterId, checks, certified: false, moduleHash: null, controllers: null, time: null, stale: false, subnet: null };
    const fail = (id, label, detail) => { check(id, false, label, detail); return out; };

    let cid;
    try { cid = principalBytes(canisterId); } catch (e) { return fail('C1', 'read the canister\'s certified state', e.message); }
    const paths = [['canister', cid, 'module_hash'], ['canister', cid, 'controllers']].map(p => p.map(x => typeof x === 'string' ? te.encode(x) : x));
    let cert;
    try {
      const content = { request_type: 'read_state', sender: Uint8Array.of(4), paths, ingress_expiry: BigInt(now + 240_000) * 1_000_000n };
      const r = await o.fetch(o.icApi + '/api/v2/canister/' + canisterId + '/read_state', { method: 'POST', headers: { 'content-type': 'application/cbor' }, body: cborEnc({ content }), signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const res = cbor(new Uint8Array(await r.arrayBuffer()));
      if (!(res.certificate instanceof Uint8Array)) throw new Error('reply holds no certificate');
      cert = cbor(res.certificate);
      if (!Array.isArray(cert.tree) || !(cert.signature instanceof Uint8Array)) throw new Error('certificate is malformed');
    } catch (e) {
      return fail('C1', 'read the canister\'s certified state', e.message);
    }
    check('C1', true, 'read the canister\'s certified state', 'read_state at ' + new URL(o.icApi).host);

    let key;
    try {
      const k = await delegatedKey(cert, cid, o);
      key = k.key;
      out.subnet = k.subnet;
    } catch (e) {
      return fail('C2', 'the signing key is delegated by the NNS root key', e.message);
    }
    check('C2', true, 'the signing key is delegated by the NNS root key', out.subnet ? 'subnet ' + out.subnet : 'signed by the root key directly (no delegation)');

    let signed;
    try { signed = await signedRoot(cert.tree, cert.signature, key); } catch (e) { return fail('C3', 'the certificate is signed by that key', e.message); }
    if (!check('C3', signed, 'the certificate is signed by that key', signed ? 'BLS12-381 over the state root' : 'signature does not verify')) return out;

    // From here the tree is the IC's word. Time first: a certificate is a
    // statement about one moment, and an old one, however genuine, can show
    // a module since replaced.
    const t = lookup(cert.tree, ['time']);
    if (t.status !== 'found') return fail('C4', 'the certificate is dated', 'no /time in the certificate');
    out.time = Number(unleb(t.value) / 1_000_000n);
    out.stale = Math.abs(now - out.time) > o.freshMs;
    check('C4', true, 'the certificate is dated', (out.stale ? 'STALE: ' : '') + 'certified at ' + new Date(out.time).toISOString() + ', ' + Math.round((now - out.time) / 1000) + 's ago');

    const SHOWS = 'the certificate shows the canister\'s module hash and controllers';
    const mh = lookup(cert.tree, ['canister', cid, 'module_hash']);
    if (mh.status === 'unknown') return fail('C5', SHOWS, 'the module hash path is pruned from the certificate');
    out.moduleHash = mh.status === 'found' ? hex(mh.value) : null;
    const ctl = lookup(cert.tree, ['canister', cid, 'controllers']);
    if (ctl.status !== 'found') return fail('C5', SHOWS, ctl.status === 'unknown' ? 'the controllers path is pruned from the certificate' : 'no controllers in the certificate');
    try {
      const list = cbor(ctl.value);
      if (!Array.isArray(list) || !list.every(isBytes)) throw new Error('controllers are not a list of principals');
      out.controllers = list.map(principalText).sort();
    } catch (e) {
      return fail('C5', SHOWS, e.message);
    }
    check('C5', true, SHOWS, (out.moduleHash ? 'module ' + out.moduleHash.slice(0, 16) + '...' : 'no module installed') + ', ' + out.controllers.length + ' controller' + (out.controllers.length === 1 ? '' : 's'));
    out.certified = checks.every(c => c.ok);
    return out;
  }

  // --- site hosts (docs/LARGE_SITES.md, section 1): a canister of one site,
  // at an origin of its own (<id>.icp0.io), which the git canister created,
  // installed its site host module in, alone controls, and copies the
  // site's served commit to. Which repo it serves is read from its own
  // answer at /.well-known/ic-git-site, and believed only with the
  // certificate that answer carries -- never on a gateway's word, which
  // could name another repo, whose recorded page would then run verified
  // at this host's origin, beside its site's storage.
  //
  // HTTP certification v2 (ic-http-certification), for the one answer read:
  // the canister's certified data is the root hash of its certification
  // tree, the IC-Certificate header carries the IC's certificate of that
  // data and a witness of the tree, and the answer is certified at
  // http_expr / <path segments> / "<$>" / sha256(expression) / "" /
  // sha256(headers hash, body hash), where the expression (the
  // IC-CertificateExpression header) names the headers the hash covers.
  // Only the response-only expression the site host uses is taken, and only
  // at the exact path, never a wildcard's entry.
  const CEL_RESPONSE_ONLY = /^default_certification\(ValidationArgs\{certification:Certification\{no_request_certification:Empty\{\},response_certification:ResponseCertification\{certified_response_headers:ResponseHeaderList\{headers:\[((?:"[^"]*"(?:,"[^"]*")*)?)\]\}\}\}\}\)$/;
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  // The representation-independent hash of a map of text keys to text or
  // number values (ic-representation-independent-hash): each key's and
  // value's sha256 side by side, sorted, and hashed whole.
  async function rih(pairs) {
    const each = await Promise.all(pairs.map(async ([k, v]) => concat(await sha256(te.encode(k)), await sha256(typeof v === 'number' ? Uint8Array.from(uleb(v)) : te.encode(v)))));
    each.sort(cmpBytes);
    return sha256(concat(...each));
  }
  // The site host's answer at /.well-known/ic-git-site, asked of it as a
  // query and taken only as its certificate covers it.
  async function wellKnown(o, canisterId) {
    const cid = principalBytes(canisterId);
    const [res] = await query(o, 'http_request', httpGet(WELL_KNOWN), canisterId);
    const status = field(res, 'status_code'), headers = field(res, 'headers'), body = field(res, 'body');
    if (!Array.isArray(headers) || !headers.every(h => Array.isArray(h) && typeof h[0] === 'string' && typeof h[1] === 'string') || !isBytes(body)) throw new Error('its answer is malformed');
    const one = name => { const h = headers.filter(([k]) => k.toLowerCase() === name); return h.length === 1 ? h[0][1] : null; };
    const header = one('ic-certificate');
    if (!header) throw new Error('its answer carries no certificate');
    const part = k => {
      const m = new RegExp('(?:^|,)\\s*' + k + '=:([A-Za-z0-9+/]*={0,2}):').exec(header);
      if (!m) throw new Error('its certificate header has no ' + k);
      return cbor(unb64(m[1]));
    };
    const version = /(?:^|,)\s*version=([0-9]+)/.exec(header);
    if (!version || version[1] !== '2') throw new Error('its certificate is not of version 2');
    const cert = part('certificate');
    if (!Array.isArray(cert.tree) || !isBytes(cert.signature)) throw new Error('its certificate is malformed');
    const { key } = await delegatedKey(cert, cid, o);
    if (!await signedRoot(cert.tree, cert.signature, key)) throw new Error('its certificate is not signed by its subnet\'s key');
    const t = lookup(cert.tree, ['time']);
    if (t.status !== 'found') throw new Error('its certificate is not dated');
    const time = Number(unleb(t.value) / 1_000_000n);
    const data = lookup(cert.tree, ['canister', cid, 'certified_data']);
    if (data.status !== 'found') throw new Error('its certificate shows no certified data for it');
    const witness = part('tree');
    if (!equal(await treeHash(witness), data.value)) throw new Error('the witness in its answer is not of its certified data');
    const expr = one('ic-certificateexpression');
    const m = expr && CEL_RESPONSE_ONLY.exec(expr);
    if (!m) throw new Error('its answer is certified under an expression this reader does not take');
    const named = (m[1] ? m[1].slice(1, -1).split('","') : []).map(h => h.toLowerCase());
    const covered = headers.map(([k, v]) => [k.toLowerCase(), v])
      .filter(([k]) => k !== 'ic-certificate' && (k === 'ic-certificateexpression' || named.includes(k)));
    const hash = await sha256(concat(await rih([...covered, [':ic-cert-status', status]]), await sha256(body)));
    const at = lookup(witness, ['http_expr', ...WELL_KNOWN.split('/').filter(Boolean), '<$>', await sha256(te.encode(expr)), '', hash]);
    if (at.status !== 'found') throw new Error(status === 404 ? 'it serves no commit' : 'its answer is not the one its certificate covers');
    if (status !== 200) throw new Error('its certified answer is ' + status);
    let info;
    try { info = JSON.parse(td.decode(body)); } catch (_) { throw new Error('its certified answer is not JSON'); }
    return { repo: info.repo, commit: info.commit, gitCanister: info.git_canister, time };
  }

  // The site host module, as the registry records it, against the module
  // a canister's certified state shows: { ok, unread, detail }. `unread`:
  // the record could not be read, so nothing can be said. The one thing
  // that ties a canister the git canister controls to the git canister's
  // own making is this module: anyone may install a module of their own
  // in a canister of their own, have it certify any repo's name and the
  // git canister's id, and then hand the canister to the git canister,
  // whose certified state then shows exactly what a site host's does.
  // ic-git's module takes the git canister's name from whoever installs
  // it and its content from its controllers alone, so a canister that
  // runs it and names the git canister was installed by the git canister.
  // No other module is known to do so, and none is taken.
  async function siteHostModule(o, st) {
    const runs = 'runs module ' + (st.moduleHash || 'none').slice(0, 16) + '...';
    let rec;
    try { rec = decodeGet((await readRecord(o, SITE_HOST_KEY)).ret); } catch (e) {
      return { ok: false, unread: true, detail: 'the ' + SITE_HOST_KEY + ' record could not be read (' + (e.message || e) + '), so it cannot be said to run ic-git\'s site host module' };
    }
    if (!rec.present) return { ok: false, detail: runs + ', and the registry holds no ' + SITE_HOST_KEY + ' record: it cannot be said to run ic-git\'s site host module' };
    if (!st.moduleHash || st.moduleHash !== rec.bundleHash) {
      return { ok: false, detail: runs + ', where ' + SITE_HOST_KEY + ' records ' + rec.bundleHash.slice(0, 16) + '... (commit ' + rec.commit.slice(0, 12) + '): not ic-git\'s site host module, or a release under way, which the record follows' };
    }
    return { ok: true, detail: 'the site host module of commit ' + rec.commit.slice(0, 12) + ' (' + st.moduleHash.slice(0, 16) + '...)' };
  }

  // Whether `canisterId` is a site host of the pinned git canister, and the
  // repo and commit it serves: { canister, siteHost, repo, commit,
  // moduleHash, controllers, stale, checks }. H1: its certified state shows
  // the git canister its only controller. H0: the module that state shows
  // is the one the ic-git#site-host record names. H2: its certified answer
  // at /.well-known/ic-git-site names a repo and commit, and that same git
  // canister.
  //
  // H0 is what makes the other two mean anything (siteHostModule): the
  // recorded module sets the name it reports from whoever installs it or
  // sends it a commit, and only a controller can do either, so a canister
  // running it that someone else made and then handed to the git canister
  // names its maker, not the git canister. A canister running any other
  // module says whatever its author wrote, and is no site host here,
  // whoever controls it now. With no record read, it is not one either:
  // nothing is taken on the two other checks alone. Between a git canister
  // upgrade and the record that follows it a genuine host fails H0
  // (docs/LARGE_SITES.md, section 1, "The verifier").
  async function readSiteHost(canisterId, options) {
    const o = { ...DEFAULTS, ...options };
    o.fetch = o.fetch || globalThis.fetch.bind(globalThis);
    const checks = [];
    const check = (id, ok, label, detail) => { checks.push({ id, ok, label, detail: detail || '' }); return ok; };
    const out = { canister: canisterId, siteHost: false, repo: null, commit: null, moduleHash: null, controllers: null, stale: false, checks };
    const H1 = 'the git canister alone controls it (a site host)', H0 = 'it runs the site host module the registry records',
      H2 = 'its certified /.well-known/ic-git-site names the site it serves';
    const st = await readCanisterState(canisterId, o);
    Object.assign(out, { moduleHash: st.moduleHash, controllers: st.controllers, stale: st.stale });
    if (!st.certified) {
      const bad = st.checks.find(c => !c.ok);
      check('H1', false, H1, 'its state could not be certified: ' + (bad ? bad.detail || bad.label : 'unknown'));
      return out;
    }
    const ctl = st.controllers;
    if (!check('H1', ctl.length === 1 && ctl[0] === o.git, H1, ctl.length === 1 && ctl[0] === o.git
      ? 'certified ' + new Date(st.time).toISOString() + (st.stale ? ' (STALE)' : '')
      : 'controlled by ' + (ctl.length ? ctl.join(', ') : 'nobody') + ': it is no site host of the git canister ' + o.git)) return out;
    const mod = await siteHostModule(o, st);
    if (!check('H0', mod.ok, H0, mod.ok || mod.unread ? mod.detail : 'it ' + mod.detail)) return out;
    let wk;
    try { wk = await wellKnown(o, canisterId); } catch (e) { check('H2', false, H2, e.message || String(e)); return out; }
    if (wk.gitCanister !== o.git) { check('H2', false, H2, 'it names ' + wk.gitCanister + ' as the git canister that copied it, not ' + o.git); return out; }
    if (typeof wk.repo !== 'string' || !wk.repo || typeof wk.commit !== 'string' || !/^[0-9a-f]{40}$/.test(wk.commit)) { check('H2', false, H2, 'it names no repo and commit'); return out; }
    if (Math.abs((o.now ?? Date.now()) - wk.time) > o.freshMs) out.stale = true;
    check('H2', true, H2, wk.repo + ' at ' + wk.commit.slice(0, 12));
    return Object.assign(out, { siteHost: true, repo: wk.repo, commit: wk.commit });
  }

  // --- backends: which canisters a verified page may call (docs/GOVERNANCE.md,
  // section 4). A page's code is verified; what it talks to is not, unless
  // that is judged too. Every judgment below rests on a certified read, so
  // nothing here takes ic-git's word for what a canister runs or who holds
  // it: ic-git's own API only names which canister is the site's backend,
  // and the registry record only says which module hash is approved.
  //
  // Kinds, in the order they are tried:
  //   system      controllers are exactly the NNS root: a ledger, the CMC.
  //   approved    controllers are exactly ic-git, and the certified module
  //               hash is the repo's <repo>#app record: a governed backend
  //               running an approved commit's build. Or ic-git itself,
  //               controlled by exactly the pinned governor, which has no
  //               controllers and runs the pinned module, with ic-git's
  //               certified module hash the ic-git#canister record. Or
  //               the git canister, likewise under its own pinned
  //               governor, with ic-git#git.
  //               Or a site host: controlled by exactly the git canister,
  //               running the module the ic-git#site-host record names.
  //   governed    ic-git (or the git canister) under its governor as above, but running a module
  //               the record does not name yet (the record follows each
  //               upgrade by a block or two, and a failed publish leaves
  //               it behind). Allowed, warned: the change was still voted.
  //   blocked     controllers are exactly ic-git but no record approves the
  //               module it runs -- the one case a verified page must not
  //               reach, since governance promised otherwise. Or
  //               controllers are exactly the git canister, but the module
  //               is not the one ic-git#site-host records, or there is no
  //               record: that module is all that says the git canister
  //               made the canister, and anyone can hand the git canister
  //               one of their own (siteHostModule). A genuine host reads
  //               so between a git canister upgrade and the record that
  //               follows it; it is not told apart from a foreign one, so
  //               it is not allowed.
  //   immutable   nobody holds it: its code can never change. Allowed.
  //   ungoverned  anyone else holds it (an owner, ic-git among others; or
  //               ic-git under a governor that is not the pinned one, or
  //               not immutable): its code is not tampered, but its holder
  //               can change it without a vote. Allowed, and said.
  //   unreadable  no certified answer: the certificate failed, or the record
  //               could not be read. Not allowed: a backend nobody can vouch
  //               for is treated as the worst it could be.
  async function judge(o, repo, canisterId) {
    const st = await readCanisterState(canisterId, o);
    const b = { canister: canisterId, kind: 'unreadable', ok: false, warn: false, detail: '', moduleHash: st.moduleHash, controllers: st.controllers, stale: st.stale };
    if (!st.certified) {
      const bad = st.checks.find(c => !c.ok);
      b.detail = 'its state could not be certified: ' + (bad ? bad.detail || bad.label : 'unknown');
      return b;
    }
    const ctl = st.controllers;
    if (ctl.length === 1 && ctl[0] === NNS_ROOT) {
      Object.assign(b, { kind: 'system', ok: true, detail: (SYSTEM[canisterId] || 'a canister') + ', controlled by the NNS root' });
    } else if (ctl.length === 1 && ctl[0] === o.canister) {
      // Governed by ic-git: approved only if the chain says this is what
      // the repo's voters approved. The record names the repo it is for, so
      // a canister ic-git holds for another repo is not this site's backend.
      let rec;
      try { rec = decodeGet((await readRecord(o, repo + APP_SUFFIX)).ret); } catch (e) { b.detail = 'controlled by ic-git, but its record could not be read: ' + e.message; return b; }
      if (!rec.present) {
        Object.assign(b, { kind: 'blocked', detail: 'controlled by ic-git alone, but the registry holds no "' + repo + APP_SUFFIX + '" record: no approved build is on record for it' });
      } else if (st.moduleHash === rec.bundleHash) {
        Object.assign(b, { kind: 'approved', ok: true, detail: 'governed by ic-git; runs the approved build of commit ' + rec.commit.slice(0, 12) });
      } else {
        Object.assign(b, { kind: 'blocked', detail: 'governed by ic-git, but runs module ' + (st.moduleHash || 'none').slice(0, 16) + '... where the record approves ' + rec.bundleHash.slice(0, 16) + '... (commit ' + rec.commit.slice(0, 12) + ')' });
      }
    } else if (canisterId === o.canister && ctl.length === 1 && o.governor && ctl[0] === o.governor.id) {
      Object.assign(b, await judgeGoverned(o, st, o.governor, CANISTER_KEY));
    } else if (canisterId === o.git && ctl.length === 1 && o.gitGovernor && ctl[0] === o.gitGovernor.id) {
      Object.assign(b, await judgeGoverned(o, st, o.gitGovernor, GIT_KEY));
    } else if (canisterId !== o.git && ctl.length === 1 && ctl[0] === o.git) {
      // Held by the git canister alone: a site host if it runs the recorded
      // module, and nothing this can vouch for otherwise. Whatever the git
      // canister installs is that module, so one running another was not
      // installed by it: it was handed over, or its release is under way.
      const mod = await siteHostModule(o, st);
      if (mod.ok) Object.assign(b, { kind: 'approved', ok: true, detail: 'an ic-git site host, controlled by the git canister alone; runs ' + mod.detail });
      else if (mod.unread) b.detail = 'controlled by the git canister alone, but ' + mod.detail;
      else Object.assign(b, { kind: 'blocked', detail: 'controlled by the git canister alone, but ' + mod.detail });
    } else if (ctl.length === 0) {
      Object.assign(b, { kind: 'immutable', ok: true, detail: 'controlled by nobody: its code can never change' });
    } else {
      const who = ctl.map(c => c === o.canister ? 'ic-git' : c.slice(0, 5) + '...').join(', ');
      Object.assign(b, { kind: 'ungoverned', ok: true, warn: true, detail: 'not governed: controlled by ' + who + ', who can change its code without a vote' });
    }
    if (b.ok && st.stale) { b.warn = true; b.detail += '; the certificate is stale (' + Math.round(((o.now ?? Date.now()) - st.time) / 60_000) + ' min old)'; }
    return b;
  }

  // ic-git, or the git canister, under its governor `g`: approved when the
  // governor is the one recorded (no controllers, the pinned module) and
  // the canister runs what its record (`key`) names. Neither is ever
  // blocked here -- every page is served by one of them -- so each
  // shortfall is a warning that says what fell short. The governor's own
  // state is certified like any other.
  async function judgeGoverned(o, st, g, key) {
    const gid = g.id.slice(0, 5) + '...';
    let gs;
    try { gs = await readCanisterState(g.id, o); } catch (e) { gs = { certified: false, checks: [{ ok: false, detail: e.message }] }; }
    const ungoverned = why => ({ kind: 'ungoverned', ok: true, warn: true, detail: 'controlled by its governor ' + gid + ', but ' + why + ': its code may change without a vote' });
    if (!gs.certified) {
      const bad = gs.checks.find(c => !c.ok);
      return ungoverned('the governor\'s state could not be certified (' + (bad ? bad.detail || bad.label : 'unknown') + ')');
    }
    if (gs.controllers.length) return ungoverned('the governor is itself controlled by ' + gs.controllers.map(c => c.slice(0, 5) + '...').join(', '));
    if (gs.moduleHash !== g.module) return ungoverned('the governor runs module ' + (gs.moduleHash || 'none').slice(0, 16) + '..., not the recorded ' + g.module.slice(0, 16) + '...');
    const voted = 'governed by its governor ' + gid + ' (no controllers; code changes only by its approvers\' vote)';
    let rec;
    try { rec = decodeGet((await readRecord(o, key)).ret); } catch (e) {
      return { kind: 'governed', ok: true, warn: true, detail: voted + '; its ' + key + ' record could not be read: ' + e.message };
    }
    if (rec.present && st.moduleHash === rec.bundleHash) {
      return { kind: 'approved', ok: true, warn: gs.stale, detail: voted + '; runs the recorded build of commit ' + rec.commit.slice(0, 12) + (gs.stale ? '; the governor\'s certificate is stale' : '') };
    }
    return { kind: 'governed', ok: true, warn: true, detail: voted + '; but runs module ' + (st.moduleHash || 'none').slice(0, 16) + '...'
      + (rec.present ? ', where ' + key + ' records ' + rec.bundleHash.slice(0, 16) + '... (commit ' + rec.commit.slice(0, 12) + ')' : ', and the registry holds no ' + key + ' record') };
  }

  // The canisters a verified page of `repo` may call, judged one by one:
  // ic-git itself (every page reads it), the git canister when it is the
  // one serving the site (`host`, as verify found it), the site host the
  // page is at (`siteHost`), the system canisters the console
  // and wallets use, and the repo's app canister if it has one (asked of
  // ic-git's API, which may lie about the id -- the judgment of that id is
  // certified, so the worst a lie buys is a different canister allowed on
  // its own merits). `ok` is false if any is blocked or unreadable; `warn`
  // is true if any is ungoverned or stale, and `warning` says which. Set
  // `canisters` to judge a list of your own instead. `check` is the row
  // the callers add to a site's checks (G), built once here so the loader
  // and both extensions describe it alike.
  async function checkBackends(repo, options) {
    const o = { ...DEFAULTS, ...options };
    o.fetch = o.fetch || globalThis.fetch.bind(globalThis);
    let ids = o.canisters;
    let note = '';
    if (!ids) {
      ids = [o.canister, ...(o.host && o.host !== o.canister ? [o.host] : []), ...(o.siteHost ? [o.siteHost] : []), ...Object.keys(SYSTEM)];
      try {
        const r = await o.fetch('https://' + o.canister + '.raw.icp0.io/api/' + encodeURIComponent(repo) + '/info', { cache: 'no-store', signal: AbortSignal.timeout(TIMEOUT_MS) });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const info = await r.json();
        if (info.app_canister) ids.push(info.app_canister);
        else note = 'the site has no app canister';
      } catch (e) {
        note = 'could not read the site\'s info (' + (e.message || e) + '); only ic-git and the system canisters were judged';
      }
    }
    ids = [...new Set(ids)];
    const backends = await Promise.all(ids.map(id => judge(o, repo, id).catch(e => ({ canister: id, kind: 'unreadable', ok: false, warn: false, detail: e.message || String(e) }))));
    const ok = backends.every(b => b.ok);
    const ungoverned = backends.filter(b => b.kind === 'ungoverned');
    const behind = backends.filter(b => b.kind === 'governed');
    const warning = ungoverned.length ? 'its backend is not governed: the site owner can change it without approval (' + ungoverned.map(b => b.canister.slice(0, 5)).join(', ') + ')'
      : behind.length ? 'a governed backend runs a module its record does not name yet (' + behind.map(b => b.canister.slice(0, 5)).join(', ') + ')'
      : backends.some(b => b.warn) ? 'a backend\'s certificate is stale' : '';
    return {
      repo, backends, note, ok, warning,
      warn: warning !== '',
      allowed: backends.filter(b => b.ok).map(b => b.canister),
      check: { id: 'G', ok, warn: warning !== '', label: 'the canisters the page may call are approved or system canisters',
        detail: backends.map(b => b.canister.slice(0, 5) + ': ' + b.detail).concat(note ? [note] : []).join('; ') },
    };
  }

  // --- git objects, each checked against its id before it is believed.
  async function object(o, oid) {
    const [raw] = await query(o, 'get_object', oid);
    if (!raw) throw new Error('object ' + oid + ' is missing');
    const got = await digest('SHA-1', raw);
    if (got !== oid) throw new Error('object ' + oid + ' hashes to ' + got);
    const nul = raw.indexOf(0);
    return { type: td.decode(raw.subarray(0, nul)).split(' ')[0], body: raw.subarray(nul + 1) };
  }
  function entry(tree, name) {
    for (let i = 0; i < tree.length;) {
      const sp = tree.indexOf(0x20, i), nul = sp < 0 ? -1 : tree.indexOf(0, sp);
      if (nul < 0) return null; // malformed: stop rather than loop
      if (td.decode(tree.subarray(sp + 1, nul)) === name) return hex(tree.subarray(nul + 1, nul + 21));
      i = nul + 21;
    }
    return null;
  }
  // The blob site::resolve_entry(repo, "") serves: the site root, and its
  // index.html when the root is a directory.
  async function entrypoint(o, commit, root) {
    const c = await object(o, commit);
    const t = c.type === 'commit' && /^tree ([0-9a-f]{40})\n/.exec(td.decode(c.body));
    if (!t) throw new Error(commit + ' is not a commit');
    let node = await object(o, t[1]);
    const parts = root.split('/').filter(Boolean);
    for (const name of parts) {
      const oid = node.type === 'tree' && entry(node.body, name);
      if (!oid) throw new Error('site root "' + root + '" is not in the attested commit');
      node = await object(o, oid);
    }
    let path = parts.join('/');
    if (node.type === 'tree') {
      const oid = entry(node.body, 'index.html');
      if (!oid) throw new Error('no index.html under the site root at the attested commit');
      node = await object(o, oid);
      path = path ? path + '/index.html' : 'index.html';
    }
    if (node.type !== 'blob') throw new Error(path + ' is not a file');
    return { path, bytes: node.body };
  }

  // --- the pinned policy (docs/EXTENSION.md) ---------------------------
  // The Content-Security-Policy that admits exactly the scripts and styles a
  // verified page loads and nothing else: each inline <script> and <style>
  // by the sha256 of its text, each external script (and modulepreload) by
  // its integrity hashes; no frames, objects or <base>, and no form sent
  // to another origin (form-action 'self': markup put into a verified page
  // cannot post what the user types elsewhere). A <script> the
  // browser does not run (a data block, a nomodule script) gets no pin. An
  // external stylesheet cannot be pinned: Chrome takes no hash source for
  // one, and a URL source admits whatever is served there to markup that
  // drops the integrity attribute.
  //
  // What the page reads as data is not this policy's: no connect-src,
  // img-src or default-src, since a verified app calls hosts of its own
  // choosing, and which ones is not in its record (SECURITY.md, "Known
  // residuals").
  //
  // Two more pins, both measured (docs/EXTENSION.md, "Measurements", 20
  // and 21). Each integrity an inline import map gives: the browser takes
  // it for a module loaded by import() or a module's static import, so the
  // hash admits that file and SRI refuses any other bytes at its URL; a
  // file the map does not list stays refused. And the hash of the empty
  // text, which admits an empty <style>: a CSS-in-JS library adds one and
  // fills it through its sheet (insertRule, which the policy leaves alone
  // anyway), and throws if the element is refused; text put in it later
  // is still refused. A map that does not parse, or gives no integrity,
  // pins nothing, as the browser then checks nothing it loads.
  //
  // It must pin exactly what the browser runs: a missing pin blocks a script
  // of the verified page, and a pin for text the browser does not run admits
  // that text as a script in altered markup. What to pin comes from
  // readPage, the walk check E makes, which refuses a page wherever it
  // cannot say what the browser will do -- so this throws only for a page
  // check E refuses, and with its reason.
  const b64 = bytes => { let s = ''; for (const x of bytes) s += String.fromCharCode(x); return btoa(s); };
  const sha256Source = async text => "'sha256-" + b64(new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(text)))) + "'";

  const EMPTY_STYLE = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='";
  const mapIntegrity = text => {
    let map;
    try { map = JSON.parse(text); } catch (_) { return []; }
    const given = map && typeof map === 'object' && !Array.isArray(map) ? map.integrity : null;
    if (!given || typeof given !== 'object' || Array.isArray(given)) return [];
    return Object.values(given).flatMap(v => typeof v === 'string' ? integritySources(v) : []);
  };

  async function derivePolicy(bytes, pageUrl) {
    const page = readPage(td.decode(bytes));
    if (page.why) throw new Error(page.why);
    const sources = async pins => [...new Set(await Promise.all(pins.map(p => typeof p === 'string' ? p : sha256Source(p.text))))].join(' ') || "'none'";
    const scripts = [...page.scripts, ...page.maps.flatMap(mapIntegrity)];
    return 'script-src ' + await sources(scripts) + '; style-src ' + await sources([EMPTY_STYLE, ...page.styles]) + "; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'self'";
  }

  // Where a page's leading white space, comments and doctype end: the
  // offset at which markup put into the text comes before everything of
  // the page's that makes an element, and after its doctype (before it,
  // the page would be read in quirks mode). Comments end where the walk
  // ends them (commentEnd): the parser also ends one at an opener
  // followed by `>` or `->`, and at `--!>`, and a reading that waits for
  // `-->` takes the markup after such an end for more comment. One that
  // never ends runs to the end of the text, and the offset is where it
  // opens. A caller that writes there still checks where the parser put
  // what it wrote (the loader does).
  function pageLead(text) {
    const hay = text.replace(/[A-Z]/g, c => c.toLowerCase());
    let i = 0;
    for (;;) {
      while (i < hay.length && isWs(hay[i])) i++;
      if (!hay.startsWith('\x3c!--', i)) break;
      const end = commentEnd(hay, i);
      if (end === -1) return i;
      i = end;
    }
    if (hay.startsWith('<!doctype', i)) {
      const gt = hay.indexOf('>', i);
      if (gt !== -1) i = gt + 1;
    }
    return i;
  }

  // The site's page on a canister's raw gateway host.
  const siteUrl = (id, repo) => 'https://' + id + '.raw.icp0.io/site/' + encodeURIComponent(repo) + '/';
  // The canister a raw gateway URL is served by, or null.
  const hostOf = href => { try { const m = /^([a-z0-9-]+)\.raw\.icp0\.io$/.exec(new URL(href).hostname); return m ? m[1] : null; } catch (_) { return null; } };
  // A site host's page: at the root of its own origin, on the gateway that
  // checks its certification.
  const siteHostUrl = id => 'https://' + id + '.icp0.io/';

  // Verify a repo's site as `host` serves it (`git` or `canister`), and
  // only as it serves it: a redirect elsewhere fails. With no host, the
  // site is fetched at ic-git's own URL, which serves it until the cut and
  // redirects to the git canister after, and the host is the canister
  // that answered -- one of the two pinned ids, or the check fails. The
  // page's objects are then read from that host.
  //
  // Or, with `siteHost`, the site its site host serves, at the root of the
  // host's own origin (the option `siteHostUrl` in place of the gateway's,
  // for a replica): readSiteHost's checks first, which say the repo (`repo`, if
  // given, must be the one); then the same checks of its page, whose
  // objects are read from the git canister that copied it there.
  async function verify(options) {
    const o = { ...DEFAULTS, ...options };
    o.fetch = o.fetch || globalThis.fetch.bind(globalThis);
    const checks = [];
    const check = (id, ok, label, detail) => { checks.push({ id, ok, label, detail: detail || '' }); return ok; };
    const out = { repo: o.repo, key: o.repo + SITE_SUFFIX, url: siteUrl(o.host || o.canister, o.repo), checks, verified: false };
    if (o.siteHost) {
      Object.assign(out, { siteHost: o.siteHost, url: o.siteHostUrl || siteHostUrl(o.siteHost), host: undefined });
      const sh = await readSiteHost(o.siteHost, o);
      checks.push(...sh.checks);
      if (!sh.siteHost) return out;
      if (o.repo && o.repo !== sh.repo) { check('H3', false, 'it serves the site asked for', 'it serves ' + sh.repo + ', not ' + o.repo); return out; }
      o.repo = out.repo = sh.repo;
      out.key = o.repo + SITE_SUFFIX;
      out.served = sh.commit;
      o.host = out.host = o.git;
    } else if (o.host && o.host !== o.canister && o.host !== o.git) { check('S', false, 'fetch the served page', o.host + ' is not an ic-git canister'); return out; }
    const key = out.key;

    const [reg, res] = await Promise.all([
      readRecord(o, key).catch(e => e),
      o.fetch(out.url, { cache: 'no-store', signal: AbortSignal.timeout(TIMEOUT_MS) }).catch(e => e),
    ]);
    if (reg instanceof Error) { check('R', false, 'read the registry', reg.message); return out; }
    Object.assign(out, { via: reg.via, note: reg.note, record: decodeGet(reg.ret) });
    if (!check('R', out.record.present, 'the registry holds "' + key + '"', out.record.present ? '' : 'no record at ' + o.registry)) return out;
    if (res instanceof Error || !res.ok) { check('S', false, 'fetch the served page', res instanceof Error ? res.message : 'HTTP ' + res.status); return out; }
    if (o.siteHost) {
      // A site host serves its page where it is; it never sends it on.
      if (res.redirected) { check('S', false, 'fetch the served page', 'it was redirected to ' + (res.url || 'another address') + ': a site host serves its page at its own root'); return out; }
    } else {
      // Where the page came from, after any redirect: a fetch that was not
      // redirected (or a test's, which says nothing) came from where it went.
      const landed = res.redirected && res.url ? hostOf(res.url) : (o.host || o.canister);
      if (landed !== o.canister && landed !== o.git) { check('S', false, 'fetch the served page', 'it was served from ' + (res.url || 'an unknown host') + ', which is no ic-git canister'); return out; }
      if (o.host && landed !== o.host) { check('S', false, 'fetch the served page', 'it was redirected to ' + res.url + ': ' + o.host + ' no longer serves it'); return out; }
      o.host = out.host = landed;
      out.url = siteUrl(landed, o.repo);
    }
    const site = await query(o, 'get_site', o.repo).catch(e => e);
    const served = new Uint8Array(await res.arrayBuffer());
    out.bytes = served;

    const h = await digest('SHA-256', served);
    check('B', h === out.record.bundleHash, 'sha256 of the served page is the recorded bundleHash', h === out.record.bundleHash ? '' : 'served page hashes to ' + h);

    let path = 'index.html';
    try {
      if (site instanceof Error) throw site;
      if (!site[0]) throw new Error('the canister reports no site for ' + o.repo);
      const e = await entrypoint(o, out.record.commit, site[0][0]);
      path = e.path;
      const same = equal(e.bytes, served);
      // A site host copies each commit the site serves after the git
      // canister has it, so for a moment it may serve the one before (or
      // the record may follow its copy). The page checked is the recorded
      // commit's either way; that its host is at another is said.
      const lag = same && out.served && out.served !== out.record.commit ? '; the site host serves commit ' + out.served.slice(0, 12) + ', whose page is the same' : '';
      check('D', same, 'the served page is ' + path + ' at the recorded commit', same ? 'every object on the way checked against its SHA-1' + lag : 'the attested file differs from what was served');
    } catch (e) {
      check('D', false, 'the served page is the recorded commit\'s entrypoint', e.message);
    }
    out.path = path;

    // Read as HTML whatever the entrypoint is named: run() hands the bytes
    // to the HTML parser, which never looks at the name, so a .json root
    // holding markup is not skipped. An XML name is the one exception,
    // refused as at publish: a browser reads that page as XML, which the
    // walk does not follow, and a record from before the guard may name one.
    const why = unverifiableSubresource(/\.(svg|xhtml)$/i.test(path) ? path : 'index.html', served);
    check('E', why === null, 'everything the page loads is inline or SRI-pinned', why || '');

    out.verified = checks.every(c => c.ok);
    // What an extension pins, and what the loader writes ahead of a page
    // it runs. Check E made the same walk, so a page that verifies is one
    // this pins.
    if (out.verified) {
      try { out.policy = await derivePolicy(served, out.url); } catch (e) { out.policyError = e.message; }
    }
    return out;
  }

  return { verify, derivePolicy, pageLead, readCanisterState, readSiteHost, checkBackends, DEFAULTS, VERSION };
})();
// === end core ===
