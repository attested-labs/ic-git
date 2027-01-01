#!/usr/bin/env node
// Checks loader/index.html's verification core:
//   - its unverifiableSubresource block is byte-identical to tools/verify.mjs's;
//   - tools/verify.mjs defaults to the canisters, registry, endpoint and
//     chain the core pins (Verifier.DEFAULTS);
//   - run in node against mainnet (canister, Sepolia registry), it verifies the
//     live sites, reads the registry through an EIP-1193 provider when one is
//     on the right chain and falls back to the RPC when not, reads nothing
//     through an RPC endpoint on another chain, and refuses a
//     tampered page and a repo with no record;
//   - its core is core/verifier.js, byte-identical (tools/sync-core.mjs);
//   - derivePolicy pins exactly the scripts and styles a page loads: fixed
//     cases offline, and both live sites produce a policy; and it refuses
//     exactly the pages check E refuses, for the same reason;
//   - where the loader writes its policy into a page it runs (the core's
//     pageLead): after the page's leading comments and doctype, each
//     comment ended where the browser's parser ends it;
//   - with --browser, in headless Chrome: the crossorigin edit "run it" makes
//     is refused whenever it would change anything but the pinned tags; the
//     policy the loader writes governs every page it runs, one whose first
//     bytes end a comment early among them, and a text whose policy the
//     parser would not put first is refused; the
//     page runs when opened from disk, a verified page it runs keeps to its
//     pinned policy, and derivePolicy agrees with a second
//     derivation from the browser's own parser on both live pages.
//
//   node tools/loader-test.mjs            # all of it (needs the network)
//   node tools/loader-test.mjs --offline  # the block comparison only
//   node tools/loader-test.mjs --browser "/path/to/Google Chrome"   # adds the
//     DOM cases; any Chromium works
//   node tools/loader-test.mjs --offline --browser <path>   # the DOM cases
//     that need no network: the two edits, the page opened from disk, and
//     the parser's agreement on the fixed pages
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
globalThis.crypto ??= webcrypto;

const read = p => readFileSync(new URL(p, import.meta.url), 'utf8');
const between = (s, a, b) => {
  const i = s.indexOf(a), j = s.indexOf(b);
  assert.ok(i >= 0 && j > i, `markers ${a} .. ${b}`);
  return s.slice(i, j);
};
const html = read('../loader/index.html');
const SHARED = ['// === shared: unverifiableSubresource ===', '// === end shared ==='];
assert.equal(between(html, ...SHARED), between(read('./verify.mjs'), ...SHARED), 'the loader\'s scanner differs from tools/verify.mjs\'s');
console.log('PASS  shared scanner block is identical to tools/verify.mjs');
// What the core takes for an ic-git host (hostOf), tools/verify.mjs must
// take too, or a host one accepts the other refuses at check S.
{
  const pattern = /\/\^\(\[a-z0-9-\]\+\)\\\.raw\\\.icp0\\\.io\$\//;
  const [core, cli] = [read('../core/verifier.js'), read('./verify.mjs')].map(s => (pattern.exec(s) || [])[0]);
  assert.ok(core, 'core/verifier.js hostOf pattern not found');
  assert.equal(cli, core, 'tools/verify.mjs hostOf differs from the core\'s');
  console.log('PASS  tools/verify.mjs recognises a serving host as the core does');
}
// Its defaults are the core's, written out in it (the tool is one file
// with no dependency): the two canisters, the registry, the endpoint and
// the chain, in its options and in the usage its header gives. Until
// 2026-12 nothing held them to Verifier.DEFAULTS.
{
  const cli = read('./verify.mjs');
  const D = new Function(read('../core/verifier.js') + '\nreturn Verifier.DEFAULTS;')();
  const opts = /\nconst opts = \{\n([\s\S]*?)\n\};\n/.exec(cli);
  assert.ok(opts, 'tools/verify.mjs: its options were not found');
  const set = name => { const m = new RegExp('^  ' + name + ': "([^"]*)",', 'm').exec(opts[1]); assert.ok(m, 'tools/verify.mjs sets no default for --' + name); return m[1]; };
  const used = name => { const m = new RegExp('^//     \\[--' + name + ' (\\S+)\\]', 'm').exec(cli); assert.ok(m, 'tools/verify.mjs: its usage names no --' + name); return m[1]; };
  for (const [name, want] of [['canister', D.canister], ['git', D.git], ['registry', D.registry], ['rpc', D.rpc], ['chain', String(D.chainId)]]) {
    assert.equal(set(name), want, 'tools/verify.mjs --' + name + ' defaults to ' + set(name) + ', the core to ' + want);
    assert.equal(used(name), want, 'tools/verify.mjs: its usage gives --' + name + ' as ' + used(name) + ', the core has ' + want);
  }
  console.log('PASS  tools/verify.mjs defaults to the core\'s canisters, registry, endpoint and chain');
}

// The loader runs nowhere a canister is named in the host: every spelling
// a gateway serves a canister's sites at, which every site there shares.
{
  const src = /const namesCanister = (host => [^\n]+);\n/.exec(html);
  assert.ok(src, 'loader/index.html namesCanister not found');
  const namesCanister = new Function('return ' + src[1])();
  const ID = '34koz-jyaaa-aaaab-ahejq-cai';
  for (const h of [ID + '.raw.icp0.io', ID + '.icp0.io', ID + '.icp1.io', ID + '.raw.ic0.app', 'x--' + ID + '.raw.icp0.io', 'a--b--' + ID + '.icp0.io',
    'ic-git--' + ID + '.icp.net', 'bkyz2-fmaaa-aaaaa-qaaaq-cai.raw.localhost', 'www.' + ID + '.example']) {
    assert.equal(namesCanister(h), true, h);
  }
  for (const h of ['', 'localhost', '127.0.0.1', 'ic-git.com', 'example.org', 'x--y.icp0.io', 'icp0.io']) {
    assert.equal(namesCanister(h), false, h);
  }
  console.log('PASS  the loader refuses to run at every host that names a canister, and only there');
}

// Each <script> element must end where its source ends. The HTML parser ends
// one at the first end tag it meets, and after a "<!--" in its text a later
// "<script" defers even that (the script-escaped state) -- either way the
// code and the element part company and the page fails to parse. Every
// script here opens with "<script>" and closes with "</script>" on its own
// line. As the parser does, each ends at the first "</script" after it; that
// one must be the own-line end tag, and the page holds no other, so no end
// tag hides in a script's text.
{
  const bad = [];
  const lower = html.toLowerCase();
  const opens = [...html.matchAll(/^<script\b[^>]*>$/gim)];
  const ends = lower.split('</script').length - 1;
  for (const m of opens) {
    const at = html.slice(0, m.index).split('\n').length;
    const start = m.index + m[0].length;
    const end = lower.indexOf('</script', start);
    if (end < 0 || html[end - 1] !== '\n' || !/^<\/script>(\n|$)/.test(html.slice(end, end + 10))) {
      bad.push(`script at line ${at} does not end at its own-line end tag`);
    } else if (html.slice(start, end).includes('<!--')) {
      bad.push(`script at line ${at} contains <!--`);
    }
  }
  if (ends !== opens.length) bad.push(`${ends} "</script" in the page for ${opens.length} scripts`);
  const ok = bad.length === 0;
  console.log(`${ok ? 'PASS' : 'FAIL'}  loader scripts hold no comment opener or end tag in their text${ok ? '' : ': ' + bad.join('; ')}`);
  if (!ok) process.exitCode = 1;
}

// The shared scanner on its own, against the cases the canister's tests pin
// (site.rs, each list named for its test), and against the loader itself,
// which is published as a site record and must pass its own check.
let scanned;
{
  const scan = new Function(between(html, ...SHARED) + '\nreturn unverifiableSubresource;')();
  const bytes = t => new TextEncoder().encode(t);
  // text_the_browser_never_parses_as_markup_is_not_scanned
  const accepted = [
    "<script>const s = '<base href=x>' + '<script src=y>';</script>",
    "<script src=a.js integrity=sha384-AAAA></script><script>'<iframe>'</script>",
    '<style>/* <link rel=stylesheet href=x> */</style>',
    '<title><base href=x></title>',
    '<textarea><meta http-equiv=refresh content=0></textarea>',
    "<SCRIPT>'<base href=x>'</Script >",
    "<script>'</scripts><base href=x>'</script>",
    '<!-- a > <base href=x> -->',
    '<!-- <script src=x> --><p>after</p>',
    "<noscript>enable JavaScript</noscript><script>'<base href=x>'</script>",
    '<xmp><base href=x></xmp>',
    "<svg></svg><script>'<base href=y>'</script>",
    '<select><option>a</option></select><textarea><iframe src=x></textarea>',
    '<svg><![CDATA[ <base href=y> ]]></svg>',
    '<plaintext><script src=x></script>',
    // accepts_self_contained_and_sri_complete_entrypoints
    '<html><script>go()</script><style>b{}</style></html>',
    '<script src="app.js" integrity="sha384-x"></script>',
    '<script src="app.js" integrity="sha384-abc=="></script>',
    '<SCRIPT SRC=app.js INTEGRITY=sha384-x></SCRIPT>',
    "<link integrity='sha384-x' rel='preload modulepreload' href='m.js'>",
    '<script type="module" src="m.js" integrity="sha384-abc"></script>',
    '<link rel="icon" href="favicon.ico">',
    '<link rel="canonical" href="https://example.com/">',
    '<img src="logo.png"><p>text</p>',
    '<div title="<script src=x>">inert</div>',
    "<img alt=it's src=logo.png><p>fine</p>",
    '<meta charset="utf-8"><meta name="viewport" content="w">',
    '<base target="_blank">',
    '<script-x src="a.js"></script-x>',
    // refuses_where_it_cannot_follow_the_parser
    '<svg viewBox="0 0 1 1"><title>Icon</title><g><path d="M0 0"/></g></svg><script>x()</script>',
    '<svg/><script>x()</script>',
    '<svg><svg></svg></svg><script>x()</script>',
    '<svg><![CDATA[ </svg> ]]></svg><script>x()</script>',
    '<math><mi>x</mi><mo>+</mo></math><script>x()</script>',
    '<select><optgroup><option>a</select><script>x()</script>',
    '<select><option>a</option><hr><option>b</option></select><style>b{}</style>',
    '<noscript><svg><path d="M0 0"/></svg></noscript>',
    // refuses_what_the_pinned_policy_refuses
    '<details open><summary>x</summary></details>',
    '<div data-on="x">x</div>',
    '<a href="/search?a=1&amp;b=2">x</a>',
    '<a href="https://example.com/javascript:not-a-scheme">x</a>',
    '<form action="/go"><button formaction="/other">x</button></form>',
    '<style>b { color: red }</style>',
    '<svg><path d="M0 0"/></svg><p>after</p>',
    '<svg><path d="M0 0"/></svg><script>x()</script>',
    '<svg><g><path d="M0 0"/></g></svg><math><mi>x</mi></math><style>b{}</style>',
    '<style>.\\@md\\:flex { display: flex } @media print { b{} }</style>',
    '<template><script type="application/json">{}</script><p></template><script>x()</script>',
    '<script type="text/plain" src="a.txt" integrity="sha384-abc"></script>',
  ];
  const refused = [
    // skips_never_hide_what_the_browser_parses
    '<!-- x --!><base href=y>',
    '<!--><base href=y>',
    '<!---><base href=y>',
    '<!-- a --> <base href=y> -->',
    '<script>a</script><base href=y>',
    '<script><!--<script>x</script><base href=y></script>-->',
    "<script>'<base href=y>'",
    '<svg><script/><base href=y></svg>',
    '<math><style><base href=y></style></math>',
    '<p></p title="> <!--"><base href=y><!-- -->',
    '<xmp><!--</xmp><base href=y>-->',
    '<noembed><!--</noembed><base href=y>-->',
    '<noframes><!--</noframes><base href=y>-->',
    '<noscript><!--</noscript><base href=y>-->',
    '<xmp><a title="</xmp><base href=y>">',
    '<noscript><base href=y></noscript>',
    '<noscript><!-- </noscript><a title=" --><base href=y>">',
    '<script-x><base href=y></script>',
    '<title:x><base href=y></title>',
    '<select><style><base href=y></style></select>',
    '<svg><![CDATA[ a > <!-- ]]><base href=y> -->',
    `<a"b='><base href=y>'>`,
    "<a ='><base href=y>'>",
    '<svg></svg><!-- > <a title=" --><iframe src=x></iframe><!-- "> -->',
    '<svg></svg><textarea><a title="</textarea><iframe src=x></iframe>"></textarea>',
    '<select></select><title><a title="</title><base href=y>"></title>',
    '<svg></svg><textarea>never closed',
    '<frameset><textarea><frame src=x></textarea></frameset>',
    '<template><col><textarea></template><iframe src=x></textarea>',
    // refuses_where_it_cannot_follow_the_parser
    '<svg><p></svg>',
    '<svg><foreignObject><p>a</p></foreignObject></svg>',
    '<svg><title><b>x</b></title></svg>',
    '<div><svg></div>',
    '<svg></math><link rel=icon href=x>',
    '<select><button>a</button></select>',
    '<select><option>a</option></div></select>',
    '<script><!-- <script> </script> --></script>',
    '<noscript><svg></noscript>',
    '<noscript><select></noscript>',
    // refuses_what_the_pinned_policy_refuses
    '<button onclick="go()">go</button>',
    '<svg><circle ONLOAD="x()"/></svg>',
    '<body onload=go()>',
    '<p style="color: red">x</p>',
    '<a href="javascript:go()">x</a>',
    '<a href="  JavaScript:go()">x</a>',
    '<a href="java\tscript:go()">x</a>',
    '<a href="&#106;avascript:go()">x</a>',
    '<form action="javascript:go()"></form>',
    '<button formaction="javascript:go()">x</button>',
    '<svg><a xlink:href="javascript:go()"><text>x</text></a></svg>',
    '<link rel="stylesheet" href="a.css" integrity="sha384-abc">',
    '<link rel="alternate stylesheet" href="b.css" integrity="sha384-abc">',
    '<svg><script>x()</script></svg>',
    '<math><style>a{}</style></math>',
    '<style>@import url(a.css); b{}</style>',
    '<select><option>a</option></select><style>@import url(a.css);</style>',
    '<style>@\\69mport url(a.css);</style>',
    '<style>@im\\70 ort url(a.css);</style>',
    '<svg><svg></svg><script>x()</script></svg>',
    '<svg></math><script>x()</script></svg>',
    '<svg><!-- > </svg> --><script>x()</script></svg>',
    '<svg a=b/><script>x()</script>',
    '<template><script>x()</script></template>',
    '<script language="&#106;avascript">x()</script>',
    '<script for="&#119;indow" event=onload>x()</script>',
    '<script src=a.js integrity=sha384-abc type="text/&#106;avascript"></script>',
    '<div one="y">x</div>',
    // refuses_entrypoints_whose_hash_would_not_prove_the_page
    '<script src="app.js"></script>',
    '<script src="https://cdn.example.com/a.js"></script>',
    '<link rel="stylesheet" href="app.css">',
    '<link rel="modulepreload" href="m.js">',
    '<script/src=app.js></script>',
    '<script data-x="y"src=app.js></script>',
    '<script data-x="y integrity=sha384-q" src=app.js></script>',
    "<img alt=it's><script src=app.js></script>",
    '<iframe src="child.html"></iframe>',
    '<frameset><frame src="child.html"></frameset>',
    '<object data="x.swf"></object>',
    '<embed src="x.svg">',
    '<iframe src="child.html" integrity="sha384-x"></iframe>',
    '<iframe srcdoc="<p>hi</p>"></iframe>',
    '<base href="https://evil.example/">',
    '<meta http-equiv="refresh" content="0;url=https://x/">',
    '<svg><script href="x.js"></script></svg>',
    '<svg><script xlink:href="x.js"/></svg>',
    '<script type="text/plain" src="a.txt"></script>',
    `<script type="module">import './app.js'</script>`,
    '<script type="speculationrules">{"prerender":[{"urls":["/other.html"]}]}</script>',
    '<script src="app.js" data-integrity="sha384-x"></script>',
    '<script src="app.js" integrity></script>',
    '<script src="app.js" integrity=""></script>',
    '<script src="app.js" integrity="sha384-"></script>',
    '<script src="app.js" integrity="lol"></script>',
    '<link rel="stylesheet" href="a.css" integrity="md5-x">',
    '<script src="app.js" integrity="sha384-===="></script>',
    '<script src="app.js" integrity="sha384-ab=c"></script>',
    '<script src="app.js" integrity="sha384-abc==="></script>',
    '<script src="app.js" integrity="SHA384-abc"></script>',
    '<link rel="modulepreload" href="m.js" integrity="Sha384-abc">',
    '<script src=x\x0Bintegrity=sha384-x></script>',
    '<link rel="style&#115;heet" href="a.css">',
    '<script src="app.js"',
    '<div class="x',
  ];
  // scan_gates_on_served_name_not_exact_extension and refuses_xml_entrypoints:
  // [path, page, refused].
  const SVG = 'xmlns="http://www.w3.org/2000/svg"';
  const named = [
    ['data.json', '{"a":"<script src=x>"}', false],
    ['contract.hex', '0x6001', false],
    ['index.htm', '{"a":"<script src=x>"}', true],
    ['app.HTML', '{"a":"<script src=x>"}', true],
    ['entry', '{"a":"<script src=x>"}', true],
    ['entry', "<script>'<base href=y>'</script>", false],
    ['v1.2/entry', '{"a":"<script src=x>"}', true],
    ['logo.svg', `<svg ${SVG}><path d="M0 0"/></svg>`, true],
    ['logo.SVG', `<svg ${SVG}/>`, true],
    ['page.xhtml', '<html xmlns="http://www.w3.org/1999/xhtml"><body>x</body></html>', true],
    ['logo.svg', `<?xml-stylesheet type="text/xsl" href="a.xsl"?><svg ${SVG}/>`, true],
    ['logo.svg', `<svg ${SVG}><h:script xmlns:h="http://www.w3.org/1999/xhtml" src="a.js"/></svg>`, true],
    ['logo.svg', `<svg ${SVG}><a x:href="javascript:go()" xmlns:x="http://www.w3.org/1999/xlink"/></svg>`, true],
    ['logo.svg', `<!DOCTYPE svg [<!ENTITY s "<script href='a.js'/>">]><svg ${SVG}>&s;</svg>`, true],
  ];
  const bad = [
    ...accepted.filter(t => scan('index.html', bytes(t)) !== null).map(t => 'refused: ' + t),
    ...refused.filter(t => scan('index.html', bytes(t)) === null).map(t => 'accepted: ' + t),
    ...named.filter(([p, t, want]) => (scan(p, bytes(t)) !== null) !== want).map(([p, t, want]) => (want ? 'accepted: ' : 'refused: ') + p + ' ' + t),
  ];
  if (scan('index.html', Uint8Array.of(0xff, 0xfe)) === null) bad.push('accepted: bytes that are not UTF-8');
  for (const b of bad) console.log('        ' + b);
  const self = scan('index.html', readFileSync(new URL('../loader/index.html', import.meta.url)));
  const ok = bad.length === 0 && self === null;
  console.log(`${ok ? 'PASS' : 'FAIL'}  scanner: ${accepted.length} accepted, ${refused.length} refused, ${named.length} by name, and the loader passes its own check${self ? ' (it did not: ' + self + ')' : ''}`);
  if (!ok) process.exitCode = 1;
  scanned = { scan, accepted, refused };
}

// The loader's core is core/verifier.js, not an edited copy of it.
{
  const src = read('../core/verifier.js').replace(/\n$/, '');
  const inline = between(html, '// === core ===', '// === end core ===') + '// === end core ===';
  const copies = ['../extension/verifier.js', '../extension-firefox/verifier.js'].map(f => read(f).replace(/\n$/, ''));
  const shared = read('../extension-firefox/content.js') === read('../extension/content.js');
  const ok = inline === src && copies.every(c => c === src) && shared;
  console.log(`${ok ? 'PASS' : 'FAIL'}  loader and both extensions carry core/verifier.js, and share content.js${ok ? '' : ' (run node tools/sync-core.mjs)'}`);
  if (!ok) process.exitCode = 1;
}

const Verifier = new Function(between(html, '// === core ===', '// === end core ===') + '\nreturn Verifier;')();

// derivePolicy on fixed pages: what it pins, what it ignores, where it
// refuses. Hashes are sha256 over the text as the parser leaves it.
// `pinnedPages` keeps the pages it pins, for --browser to put to the
// browser's own parser.
const pinnedPages = [];
{
  const { createHash } = await import('node:crypto');
  const h = t => "'sha256-" + createHash('sha256').update(t).digest('base64') + "'";
  const I = 'sha384-XIhEYmHnXytH69pjI0KFgnptcvdZ2ZdkD3c+uSIC3Xoxuc+tCO3UX4l1/JieQMTS';
  const J = 'sha512-' + 'A'.repeat(86) + '==';
  const page = 'https://example.raw.icp0.io/site/r/';
  const tail = "; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'self'";
  // The empty text's hash, which every policy pins for an empty <style>.
  const E = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='";
  const none = `script-src 'none'; style-src ${E}` + tail, one = `script-src ${h('x()')}; style-src ${E}` + tail;
  const policy = t => Verifier.derivePolicy(new TextEncoder().encode(t), page);
  const cases = [
    ['nothing to run', '<p>hi</p>', `script-src 'none'; style-src ${E}` + tail],
    ['inline script and style, in order', '<style>a{}</style><script>x()</script><script>y()</script>',
      `script-src ${h('x()')} ${h('y()')}; style-src ${E} ${h('a{}')}` + tail],
    ['CRLF and CR become LF before hashing', '<script>a()\r\nb()\rc()</script>', `script-src ${h('a()\nb()\nc()')}; style-src ${E}` + tail],
    ['uppercase tags, original text hashed', '<SCRIPT>Go()</SCRIPT>', `script-src ${h('Go()')}; style-src ${E}` + tail],
    ['external script by every integrity token', `<script src=a.js integrity="${I} ${J}?x"></script>`, `script-src '${I}' '${J}'; style-src ${E}` + tail],
    ['an external stylesheet, even with integrity', `<link rel="Stylesheet" href="./s.css" integrity="${I}">`, /external stylesheet/],
    ['modulepreload by integrity', `<link rel=modulepreload href=m.js integrity="${I}">`, `script-src '${I}'; style-src ${E}` + tail],
    ['same script twice, pinned once', '<script>x()</script><script>x()</script>', `script-src ${h('x()')}; style-src ${E}` + tail],
    ['a script in a comment is not pinned', '\x3c!-- <script>no()</script> --><script>yes()</script>', `script-src ${h('yes()')}; style-src ${E}` + tail],
    ['a script in an attribute value is not pinned', '<p title="<script>no()</script>"><script>yes()</script>', `script-src ${h('yes()')}; style-src ${E}` + tail],
    ['a script in a title is not pinned', '<title><script>no()</script></title><script>yes()</script>', `script-src ${h('yes()')}; style-src ${E}` + tail],
    ['a <script-x> element is not a script', '<script-x>no()</script-x>', `script-src 'none'; style-src ${E}` + tail],
    ['external script without integrity', '<script src=a.js></script>', /no enforceable integrity/],
    ['a script inside svg', '<svg><script>x()</script></svg>', /inside <svg> or <math>/],
    ['a style inside math', '<math><style>a{}</style></math>', /inside <svg> or <math>/],
    ['a script never closed', '<script>x()', /never closed/],
    ['a script under an svg title', '<svg><title><script>x()</script></title></svg>', /markup in <title> inside <svg> or <math>/],
    ['a script under a raw-text tag in a select', '<select><xmp><script>x()</script></xmp></select>', /<xmp> inside <select>/],
    ['a script after a closed svg', '<svg viewBox="0 0 1 1"><title>Icon</title><g><path d="M0 0"/></g></svg><script>x()</script>', one],
    ['a script after a self-closing svg', '<svg/><script>x()</script>', one],
    ['an unquoted value ending in / does not self-close', '<svg a=b/><script>x()</script>', /inside <svg> or <math>/],
    ['a script after a nested svg closes', '<svg><svg></svg></svg><script>x()</script>', one],
    ['a script between a nested svg and the outer end tag', '<svg><svg></svg><script>x()</script></svg>', /inside <svg> or <math>/],
    ['CDATA in svg is text', '<svg><![CDATA[ </svg> ]]></svg><script>x()</script>', one],
    ['a script after markup in foreignObject', '<svg><foreignObject><p>a</p></foreignObject></svg><script>x()</script>', /markup in <foreignobject>/],
    ['a script after a tag that breaks out of svg', '<svg><p></svg><script>x()</script>', /<p> inside <svg> or <math>/],
    ['a script after an end tag the svg does not own', '<div><svg></div><script>x()</script>', /<\/div> inside <svg> or <math>/],
    ['markup in foreignObject, even with nothing to pin after it', '<script>x()</script><svg><foreignObject><p>a</p></foreignObject></svg>', /markup in <foreignobject>/],
    ['svg textarea is markup, its script refused', '<svg><textarea><script>x()</script></textarea></svg>', /inside <svg> or <math>/],
    ['a textarea after a closed select is raw text again', '<select><option>a</option></select><textarea><script>no()</script></textarea>', none],
    ['a script after a closed select', '<select><optgroup><option>a</select><script>x()</script>', one],
    ['a script after a select that holds more than options', '<select><button>a</button></select><script>x()</script>', /<button> inside <select>/],
    ['an iframe, whatever it holds', '<iframe><script>no()</script></iframe>', /<iframe> loads content/],
    ['a script after plaintext is not pinned', '<plaintext><script>no()</script>', none],
    ['a double-escaped script', '<script>\x3c!-- <script> </script> --></script>', /where it ends is ambiguous/],
    ['a data block is not pinned', '<script type="application/json">no()</script><script>x()</script>', one],
    ['a data block with a src still needs integrity', '<script type=text/plain src=a.txt></script>', /no enforceable integrity/],
    ['a data block with a src and integrity is not pinned', `<script type=text/plain src=a.txt integrity="${I}"></script>`, none],
    ['a nomodule script is not pinned', '<script nomodule>no()</script><script>x()</script>', one],
    ['a JavaScript type with parameters is a data block', '<script type="text/javascript; charset=utf-8">no()</script>', none],
    ['a type of only spaces is a data block', '<script type=" ">no()</script>', none],
    ['an empty type, a padded type and a language run', '<script type="">a()</script><script type=" Text/JavaScript ">b()</script><script language=JavaScript1.2>c()</script>',
      `script-src ${h('a()')} ${h('b()')} ${h('c()')}; style-src ${E}` + tail],
    ['a language that is not JavaScript is not pinned', '<script language=vbscript>no()</script>', none],
    ['type wins over language', `<script type=module language=vbscript src=m.js integrity="${I}"></script>`, `script-src '${I}'; style-src ${E}` + tail],
    ['a module with nomodule runs', `<script type=module nomodule src=m.js integrity="${I}"></script>`, `script-src '${I}'; style-src ${E}` + tail],
    ['an inline module', '<script type=module>x()</script>', /inline <script type=module>/],
    ['an import map is pinned', '<script type=importmap>{}</script>', `script-src ${h('{}')}; style-src ${E}` + tail],
    ['the integrity an import map gives is pinned after the scripts', `<script type=importmap>{"integrity":{"/a.js":"${I}","./b.js":"${J}?x"}}</script><script>x()</script>`,
      `script-src ${h(`{"integrity":{"/a.js":"${I}","./b.js":"${J}?x"}}`)} ${h('x()')} '${I}' '${J}'; style-src ${E}` + tail],
    ['an import map that does not parse pins only its text', '<script type=importmap>{"integrity":</script>', `script-src ${h('{"integrity":')}; style-src ${E}` + tail],
    ['an import map integrity that is not enforceable, or not a string, is not pinned', `<script type=importmap>{"integrity":{"/a.js":"SHA384-x","/b.js":["${I}"],"/c.js":"md5-x"}}</script>`,
      `script-src ${h(`{"integrity":{"/a.js":"SHA384-x","/b.js":["${I}"],"/c.js":"md5-x"}}`)}; style-src ${E}` + tail],
    ['an import map in a data block gives nothing', `<script type=application/json>{"integrity":{"/a.js":"${I}"}}</script>`, `script-src 'none'; style-src ${E}` + tail],
    ['a handler for something else is not pinned', '<script for=document event=onclick>no()</script><script for=" Window " event="onload()">x()</script>', one],
    ['a type holding a character reference', '<script type="text/&#106;avascript">x()</script>', /character reference/],
    ['a script inside a template', '<template><script>x()</script></template>', /inside <template>/],
    ['a data block inside a template, a script after it', '<template><script type=application/json>no()</script><p></template><script>x()</script>', one],
  ];
  const bad = [];
  for (const [name, input, want] of cases) {
    let got;
    try { got = await policy(input); } catch (e) { got = e; }
    const ok = want instanceof RegExp ? got instanceof Error && want.test(got.message) : got === want;
    if (typeof want === 'string') pinnedPages.push([name, input, want]);
    if (!ok) bad.push(`${name}: got ${got instanceof Error ? 'Error ' + got.message : got}`);
  }
  for (const b of bad) console.log('        ' + b);
  console.log(`${bad.length ? 'FAIL' : 'PASS'}  derivePolicy: ${cases.length - bad.length}/${cases.length} fixed pages`);
  if (bad.length) process.exitCode = 1;

  // Check E and derivePolicy are one walk: a page check E accepts gets a
  // policy, and a page it refuses is refused a policy for the same reason.
  const { scan, accepted, refused } = scanned;
  const pages = [...accepted, ...refused, ...cases.map(c => c[1])];
  const apart = [];
  for (const t of pages) {
    const why = scan('index.html', new TextEncoder().encode(t));
    const got = await policy(t).catch(e => e);
    if (why === null ? typeof got !== 'string' : !(got instanceof Error && got.message === why)) apart.push(t);
    else if (why === null && accepted.includes(t)) pinnedPages.push(['check E accepts ' + t, t, got]);
  }
  for (const t of apart) console.log('        ' + t);
  console.log(`${apart.length ? 'FAIL' : 'PASS'}  check E and derivePolicy agree on ${pages.length - apart.length}/${pages.length} fixed pages`);
  if (apart.length) process.exitCode = 1;
}

// Where the loader writes its <base> and its policy (pageLead): past the
// leading white space, comments and doctype, a comment ending where the
// parser ends it. `|` marks the place in each page.
const leadPages = [
  ['an empty page', '|'],
  ['no doctype', '|<p>x</p>'],
  ['a doctype', '<!doctype html>|<html><head></head><body>x</body></html>'],
  ['a doctype in capitals, with a public id', '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN">|<p>'],
  ['white space and comments before the doctype', ' \n\x3c!-- a -->\t\x3c!-- b -->\n<!doctype html>|<p>'],
  ['white space after the doctype stays with the page', '<!doctype html>|\n<p>'],
  ['a comment after the doctype stays with the page', '<!doctype html>|\x3c!-- c --><p>'],
  ['an empty comment, then markup, then --> (2026-12-21)', '\x3c!-->|<p>--><script>x()</script>'],
  ['...ended by ->', '\x3c!--->|<p>--><script>x()</script>'],
  ['a comment ended by --!>', '\x3c!-- a --!>|<p>--><script>x()</script>'],
  ['...then a doctype', '\x3c!-- a --!><!doctype html>|<p>-->'],
  ['a comment holding an empty one ends with it', '\x3c!-- \x3c!--> |--><p>'],
  ['a comment that never ends', ' |\x3c!-- <p>'],
  ['a bogus comment is the page\'s', '|<!x><!doctype html><p>'],
  ['a doctype that never ends', '|<!doctype html'],
  ['text first', '|x \x3c!-- a --><!doctype html>'],
];
{
  const bad = [];
  for (const [name, marked] of leadPages) {
    const want = marked.indexOf('|'), page = marked.replace('|', '');
    const got = Verifier.pageLead(page);
    if (got !== want) bad.push(`${name}: at ${got}, not ${want}`);
  }
  for (const b of bad) console.log('        ' + b);
  console.log(`${bad.length ? 'FAIL' : 'PASS'}  the loader's policy goes after a page's leading comments and doctype, as the parser reads them: ${leadPages.length - bad.length}/${leadPages.length} pages`);
  if (bad.length) process.exitCode = 1;
}

const browser = process.argv[process.argv.indexOf('--browser') + 1];
if (process.argv.includes('--browser')) await domCases(browser);
if (process.argv.includes('--offline')) process.exit(process.exitCode ?? 0);

const { rpc } = Verifier.DEFAULTS;
const pass = (label, cond, r) => {
  if (!cond) {
    console.log(`FAIL  ${label}`);
    for (const c of r?.checks ?? []) console.log(`        ${c.ok ? 'pass' : 'fail'} ${c.id} ${c.label} ${c.detail}`);
    process.exitCode = 1;
  } else console.log(`PASS  ${label}`);
};
// A stand-in for window.ethereum that answers eth_calls from the public RPC.
const provider = chainId => ({
  async request({ method, params }) {
    if (method === 'eth_chainId') return '0x' + chainId.toString(16);
    const r = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    return (await r.json()).result;
  },
});

for (const repo of ['ic-vote', 'ic-git']) {
  const r = await Verifier.verify({ repo });
  pass(`${repo}: verified through the RPC`, r.verified && r.checks.map(c => c.id).join() === 'R,B,D,E', r);
  // A page that links a stylesheet cannot be pinned until it inlines it.
  const unpinned = /external stylesheet/.test(r.policyError || '');
  pass(`${repo}: and ${unpinned ? 'refused a pin' : 'pinned'} (${r.policy ? r.policy.split(';').slice(0, 2).map(d => d.trim().split(' ').length - 1).join(' script, ') + ' style source(s)' : r.policyError})`, unpinned || (typeof r.policy === 'string' && !r.policyError), r);
}

let r = await Verifier.verify({ repo: 'ic-vote', provider: provider(11155111) });
pass('a provider on Sepolia is used for the registry read', r.verified && r.via === 'wallet', r);

r = await Verifier.verify({ repo: 'ic-vote', provider: provider(1) });
pass('a provider on another chain falls back to the RPC, and says so', r.verified && r.via !== 'wallet' && /chain 1\b/.test(r.note), r);

// The RPC endpoint itself on another chain (here it says mainnet): no
// record is read through it, so nothing verifies. Its own URL, so the
// answer the core keeps for the default endpoint is not this one.
const otherChain = rpc + '?chain-test';
const onMainnet = async (url, init) => {
  if (String(url) === otherChain && /eth_chainId/.test(String(init?.body))) return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x1' }));
  return fetch(url, init);
};
r = await Verifier.verify({ repo: 'ic-vote', rpc: otherChain, fetch: onMainnet }).catch(e => ({ verified: false, error: e.message }));
pass('an RPC endpoint on another chain: no record is read through it, nothing verifies',
  !r.verified && /chain 1\b/.test(r.error || (r.checks || []).map(c => c.detail).join(' ')), r);

// One byte appended to the served page: both the hash and the git walk must
// catch it, and nothing may call it verified.
const tampered = async (url, init) => {
  const res = await fetch(url, init);
  if (!String(url).includes('/site/')) return res;
  const body = new Uint8Array(await res.arrayBuffer());
  return new Response(Uint8Array.from([...body, 0x20]), { status: res.status, headers: res.headers });
};
r = await Verifier.verify({ repo: 'ic-vote', fetch: tampered });
const failed = r.checks.filter(c => !c.ok).map(c => c.id).join();
pass('a tampered page fails B and D', !r.verified && failed === 'B,D', r);

// A canister that answers get_object with the wrong object: every reply
// after the first replays the first (the commit). The SHA-1 check must
// refuse it rather than walk a tree it was handed.
let first = null;
const lying = async (url, init) => {
  const isObject = init?.body instanceof Uint8Array && Buffer.from(init.body).includes('get_object');
  if (!isObject) return fetch(url, init);
  if (first) return new Response(first, { status: 200 });
  const res = await fetch(url, init);
  first = new Uint8Array(await res.arrayBuffer());
  return new Response(first, { status: 200 });
};
r = await Verifier.verify({ repo: 'ic-vote', fetch: lying });
pass('a wrong object from get_object fails D on its hash', !r.verified && /hashes to/.test(r.checks.find(c => c.id === 'D')?.detail), r);

r = await Verifier.verify({ repo: 'no-such-repo-' + Date.now() });
pass('a repo with no record fails at the registry', !r.verified && r.checks.length === 1 && r.checks[0].id === 'R', r);

// After the cut (docs/CANISTER_SPLIT.md, step 16.6) ic-git's own URL
// redirects to the git canister, which then answers every query. Live
// since 2026-11-16, so the redirect is the real one and the stub only
// records which canister each query went to; a redirect anywhere else is
// stood in for (the landing forged) and must be refused.
const { canister: UMOBS, git: GIT } = Verifier.DEFAULTS;
const asked = [];
const cut = landing => async (url, init) => {
  url = String(url);
  const q = /\/api\/v2\/canister\/([a-z0-9-]+)\/query$/.exec(url);
  if (q) asked.push(q[1]);
  const res = await fetch(url, init);
  if (!url.includes('/site/') || !landing) return res;
  const bytes = await res.arrayBuffer();
  return { ok: res.ok, status: res.status, redirected: true, url: url.replace(UMOBS, landing), arrayBuffer: async () => bytes };
};
r = await Verifier.verify({ repo: 'ic-vote', fetch: cut(null) });
pass('redirected to the git canister (live): verified there, its objects read from it', r.verified && r.host === GIT && r.url.startsWith('https://' + GIT + '.raw.icp0.io/site/ic-vote/') && asked.length > 0 && asked.every(id => id === GIT), r);
r = await Verifier.verify({ repo: 'ic-vote', fetch: cut('ryjl3-tyaaa-aaaaa-aaaba-cai') });
pass('redirected to another canister: refused at S', !r.verified && r.checks.at(-1).id === 'S' && /no ic-git canister/.test(r.checks.at(-1).detail), r);
r = await Verifier.verify({ repo: 'ic-vote', host: UMOBS, fetch: cut(null) });
pass('asked for the page as ic-git serves it, and redirected (live): refused at S, since ic-git no longer serves it', !r.verified && r.checks.at(-1).id === 'S' && /no longer serves it/.test(r.checks.at(-1).detail), r);
r = await Verifier.verify({ repo: 'ic-vote', host: 'ryjl3-tyaaa-aaaaa-aaaba-cai' });
pass('asked to read another canister as the host: refused at S', !r.verified && r.checks.length === 1 && r.checks[0].id === 'S', r);
const be = await Verifier.checkBackends('ic-vote', { host: GIT });
pass('a site the git canister serves has it judged among its backends', be.backends.some(b => b.canister === GIT), be);

// The crossorigin edit, run where DOMParser exists. withCrossorigin is taken
// from the file as written and evaluated in a page, over the DevTools
// protocol (no dependencies).
async function domCases(bin) {
  const fn = between(html, '  function withCrossorigin(src) {', '  function run(r) {');
  const S = "sha384-XIhEYmHnXytH69pjI0KFgnptcvdZ2ZdkD3c+uSIC3Xoxuc+tCO3UX4l1/JieQMTS";
  const cases = [
    ['pinned stylesheet and module script', `<!doctype html><head><link rel="stylesheet" href="a.css" integrity="${S}"><script type="module" src="a.js" integrity="${S}"></script></head><body>x</body>`, 2],
    ['self-closing and unquoted', `<!doctype html><link rel=stylesheet href=a.css integrity="${S}"/><link rel=stylesheet href=b.css integrity=${S} /><link rel=stylesheet href=c.css integrity=${S}>`, 3],
    ['unquoted value ending in / before >: refused, the edit would change it', `<!doctype html><link rel=stylesheet href=a.css integrity=${S}/>`, 'refused'],
    ['decoy in a comment inside <html>', `<!doctype html><p>x</p><!-- <script src=x integrity=${S}> -->`, 'refused'],
    ['already crossorigin: untouched', `<!doctype html><link rel=stylesheet href=a.css integrity="${S}" crossorigin="use-credentials">`, 0],
    ['decoy in inline script text', `<!doctype html><script>const t = '<script src=x integrity=${S}>';</script>`, 'refused'],
    ['decoy in a comment', `<!doctype html><!-- <link rel=stylesheet href=x integrity=${S}> --><p>x</p>`, 'refused'],
    ['decoy in a style block', `<!doctype html><style>/* <link integrity=${S}> */</style>`, 'refused'],
    ['> inside a quoted value', `<!doctype html><link title="a>b" rel=stylesheet href=x integrity="${S}">`, 'refused'],
  ];
  const expr = `(() => { ${fn.replace(/\n  }\n?$/, '\n  }')} ; return ${JSON.stringify(cases)}.map(([name, src]) => { try { const out = withCrossorigin(src); return (out.match(/crossorigin="anonymous"/g) || []).length; } catch (e) { return 'refused'; } }); })()`;
  const dir = mkdtempSync(join(tmpdir(), 'loader-test-'));
  const port = 9400 + Math.floor(Math.random() * 500);
  const chrome = spawn(bin, ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`, 'about:blank'], { stdio: 'ignore' });
  try {
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    let target;
    for (let i = 0; i < 50 && !target; i++) {
      await sleep(200);
      try { target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json(); } catch {}
    }
    assert.ok(target, 'headless browser did not start');
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise(r => { ws.onopen = r; });
    let seq = 0;
    const pending = {}, thrown = [];
    let loaded = null;
    ws.onmessage = m => {
      const d = JSON.parse(m.data);
      if (pending[d.id]) { pending[d.id](d.error ? Promise.reject(new Error(`${d.error.message} (${d.error.code})`)) : d.result); delete pending[d.id]; }
      if (d.method === 'Runtime.exceptionThrown') thrown.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
      if (d.method === 'Page.loadEventFired' && loaded) loaded();
    };
    const send = (method, params = {}) => new Promise(r => { pending[++seq] = r; ws.send(JSON.stringify({ id: seq, method, params })); });
    const res = await send('Runtime.evaluate', { expression: expr, returnByValue: true });
    assert.ok(!res.exceptionDetails, JSON.stringify(res.exceptionDetails));
    res.result.value.forEach((got, i) => {
      const [name, , want] = cases[i];
      const ok = got === want;
      console.log(`${ok ? 'PASS' : 'FAIL'}  crossorigin edit: ${name} -> ${want}${ok ? '' : ` (got ${got})`}`);
      if (!ok) process.exitCode = 1;
    });

    // The policy the loader writes ahead of a page it runs (underPolicy,
    // policyFirst, taken from the file as written, with the core beside
    // them). Each page is written as run() writes it, into a frame, under
    // a policy that runs no script: a script of the page that runs has
    // escaped the policy. Then the reading run() had before 2026-12-21,
    // which took a comment to end only at "-->": what it would write is
    // put to policyFirst, which must refuse every text whose policy the
    // parser does not put first.
    {
      const fns = between(html, "  const XHTML = 'http://www.w3.org/1999/xhtml';", '  function run(r) {');
      const esc = /\n  (const esc = [^\n]+)\n/.exec(html);
      assert.ok(esc, 'loader/index.html esc not found');
      const SCRIPT = '<script>parent.postMessage("ran", "*")</script>';
      const pages = [
        ['a plain page', '<!doctype html><html><head><title>t</title></head><body>' + SCRIPT, 'held'],
        ['no doctype, a script first', SCRIPT, 'held'],
        ['comments, then a doctype', '\x3c!-- a --> \x3c!-- b --><!DOCTYPE html>' + SCRIPT, 'held'],
        ['an empty comment, markup, then -->: the meta would land in the body', '\x3c!--><p>-->' + SCRIPT, 'unheld'],
        ['an empty comment, a script, then -->: the script would come first', '\x3c!-->' + SCRIPT + '-->', 'unheld'],
        ['...ended by ->', '\x3c!--->' + SCRIPT + '-->', 'unheld'],
        ['a comment ended by --!>, markup, then -->', '\x3c!-- x --!><p>-->' + SCRIPT, 'unheld'],
        ['...and a doctype after it', '\x3c!-- x --!><p>--><!doctype html>' + SCRIPT, 'unheld'],
        ['a bogus comment, then a script', '<!x>' + SCRIPT, 'held'],
      ];
      const expr = `(async () => {
        ${between(html, '// === core ===', '// === end core ===')}
        ${esc[1]}
        ${fns}
        const POLICY = "script-src 'none'", URL_ = 'https://example.invalid/site/r/';
        // What the reading before 2026-12-21 would write.
        const old = src => {
          const lead = /^(?:\\s|\\x3c!--[\\s\\S]*?-->)*(?:<!doctype[^>]*>)?/i.exec(src)[0].length;
          return [src.slice(0, lead) + '<base href="' + esc(URL_) + '"><meta http-equiv="Content-Security-Policy" content="' + esc(POLICY) + '">' + src.slice(lead), lead];
        };
        // Written into a frame as run() writes the page: whether a script of it runs.
        const runs = html => new Promise(done => {
          const f = document.createElement('iframe');
          document.body.appendChild(f);
          const heard = e => { if (e.source === f.contentWindow) finish(true); };
          const finish = ran => { removeEventListener('message', heard); f.remove(); done(ran); };
          addEventListener('message', heard);
          f.contentDocument.open(); f.contentDocument.write(html); f.contentDocument.close();
          setTimeout(() => finish(false), 300);
        });
        const out = [];
        for (const [, src] of ${JSON.stringify(pages)}) {
          let mine;
          try { mine = (await runs(underPolicy(src, URL_, POLICY))) ? 'ran' : 'held'; } catch (e) { mine = 'refused'; }
          const [was, lead] = old(src);
          out.push([mine, (await runs(was)) ? 'ran' : 'held', policyFirst(was, lead, URL_, POLICY) ? 'taken' : 'refused', await runs(src) ? 'ran' : 'held']);
        }
        return JSON.stringify(out);
      })()`;
      const res = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
      assert.ok(!res.exceptionDetails, JSON.stringify(res.exceptionDetails));
      JSON.parse(res.result.value).forEach(([mine, was, check, bare], i) => {
        const [name, , kind] = pages[i];
        // Every page runs its script when written with no policy (the
        // frame works); none does as the loader writes it now. The old
        // reading held the first kind and let the second run, and the
        // check on the parsed text refuses exactly those.
        const want = kind === 'held' ? ['held', 'held', 'taken', 'ran'] : ['held', 'ran', 'refused', 'ran'];
        const ok = JSON.stringify([mine, was, check, bare]) === JSON.stringify(want);
        console.log(`${ok ? 'PASS' : 'FAIL'}  the loader's policy: ${name} -> ${kind === 'held' ? 'governed, as before' : 'governed now; the old reading let its script run, and the parsed check refuses that text'}${ok ? '' : ` (got ${[mine, was, check, bare]}, want ${want})`}`);
        if (!ok) process.exitCode = 1;
      });
    }

    // The page itself, opened from disk as a user opens it: every script
    // parses and runs, and ?repo= fills the form and starts a check (with
    // --offline it is opened with no repo, and checks nothing).
    const offline = process.argv.includes('--offline');
    await send('Runtime.enable');
    await send('Page.enable');
    const load = new Promise(r => { loaded = () => r(true); setTimeout(() => r(false), 15_000).unref(); });
    const nav = await send('Page.navigate', { url: new URL('../loader/index.html' + (offline ? '' : '?repo=no-such-repo'), import.meta.url).href });
    assert.ok(!nav.errorText, nav.errorText);
    assert.ok(await load, 'loader/index.html did not fire load');
    const page = (await send('Runtime.evaluate', { returnByValue: true, expression:
      "JSON.stringify({ core: typeof Verifier, repo: document.getElementById('repo').value, out: document.getElementById('out').textContent.length > 0 })" })).result.value;
    const want = JSON.stringify(offline ? { core: 'object', repo: '', out: false } : { core: 'object', repo: 'no-such-repo', out: true });
    const loads = page === want && thrown.length === 0;
    console.log(`${loads ? 'PASS' : 'FAIL'}  loader/index.html opened from disk: scripts run${offline ? '' : ', ?repo= fills the form and starts a check'}${loads ? '' : ` (got ${page}; ${thrown.join(' | ') || 'no exceptions'})`}`);
    if (!loads) process.exitCode = 1;
    if (offline) console.log('SKIP  a verified page run from the loader (ic-vote, live): not with --offline');

    // A verified page run from the loader (?run=1 runs it once verified):
    // ic-vote's, whose script writes a link to its own origin, so the link
    // is the proof that its pinned script ran. It runs under the policy the
    // extensions pin, written ahead of it, so a script added afterwards
    // (here by the test, as an injected one would be) does not run.
    thrown.length = 0;
    const ran = new Promise(r => { loaded = () => r(true); setTimeout(() => r(false), 60_000).unref(); });
    if (!offline) await send('Page.navigate', { url: new URL('../loader/index.html?repo=ic-vote&run=1', import.meta.url).href });
    if (!offline) await ran;
    let run;
    for (let i = 0; i < 60 && !offline; i++) {
      await sleep(1_000);
      run = JSON.parse((await send('Runtime.evaluate', { returnByValue: true, expression:
        "JSON.stringify({ policy: (document.querySelector('meta[http-equiv=\"Content-Security-Policy\"]') || {}).content || '', text: document.body ? document.body.innerText.replace(/\\s+/g, ' ').slice(0, 160) : '' })" })).result.value);
      if (/The ballot page is at/.test(run.text)) break;
    }
    if (!offline) {
    run.injected = (await send('Runtime.evaluate', { returnByValue: true, expression:
      "(() => { const s = document.createElement('script'); s.textContent = 'window.__injected = 1'; document.head.appendChild(s); return window.__injected || 0; })()" })).result.value;
    const pinned = /The ballot page is at https:\/\//.test(run.text) && /^script-src /.test(run.policy) && run.injected === 0;
    console.log(`${pinned ? 'PASS' : 'FAIL'}  a verified page run from the loader: its pinned script runs, under the pinned policy, and a script added after it does not${pinned ? '' : ` (got ${JSON.stringify(run)})`}`);
    if (!pinned) process.exitCode = 1;
    }

    // derivePolicy against a second derivation written from the browser's
    // own parser, on both live pages: the scripts and styles the DOM holds,
    // in document order, hashed from their parsed text.
    const fromDom = `async (url, html) => {
      const doc = new DOMParser().parseFromString(html ?? await (await fetch(url, { cache: 'no-store' })).text(), 'text/html');
      const b64 = a => btoa(String.fromCharCode(...a));
      const h = async t => "'sha256-" + b64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)))) + "'";
      const ints = v => (v || '').split(/[ \\t\\n\\r\\f]+/).map(t => t.split('?')[0]).filter(t => /^sha(256|384|512)-[A-Za-z0-9+\\/]+={0,2}$/.test(t)).map(t => "'" + t + "'");
      const scripts = [], styles = ["'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='"], mapped = [];
      // Whether a script runs, from the attributes as the parser decoded
      // them: a data block, a nomodule script and a handler for another
      // event do not.
      const js = /^(application\\/(x-)?(ecma|java)script|text\\/((x-)?(ecma|java)script|javascript1\\.[0-5]|jscript|livescript))$/i;
      const strip = v => v.replace(/^[ \\t\\n\\f\\r]+|[ \\t\\n\\f\\r]+$/g, '');
      const runs = el => {
        const type = el.getAttribute('type'), lang = el.getAttribute('language');
        const t = type !== null ? (type === '' ? 'text/javascript' : strip(type)) : lang ? 'text/' + lang : 'text/javascript';
        if (/^(module|importmap)$/i.test(t)) return true;
        if (!js.test(t) || el.hasAttribute('nomodule')) return false;
        if (el.hasAttribute('for') && el.hasAttribute('event')) {
          return /^window$/i.test(strip(el.getAttribute('for'))) && /^onload(\\(\\))?$/i.test(strip(el.getAttribute('event')));
        }
        return true;
      };
      for (const el of doc.querySelectorAll('script, link[rel~="modulepreload" i]')) {
        if (el.localName === 'script' && !runs(el)) continue;
        if (el.localName === 'link' || el.hasAttribute('src')) scripts.push(...ints(el.getAttribute('integrity')));
        else scripts.push(await h(el.textContent));
        // An inline import map: the integrity it gives, pinned after the scripts.
        if (el.localName === 'script' && !el.hasAttribute('src') && /^importmap$/i.test(strip(el.getAttribute('type') || ''))) {
          try {
            const g = JSON.parse(el.textContent).integrity;
            if (g && typeof g === 'object' && !Array.isArray(g)) for (const v of Object.values(g)) if (typeof v === 'string') mapped.push(...ints(v));
          } catch (_) {}
        }
      }
      if (doc.querySelector('link[rel~="stylesheet" i][href]')) return 'refused: external stylesheet';
      for (const el of doc.querySelectorAll('style')) styles.push(await h(el.textContent));
      const s = l => [...new Set(l)].join(' ') || "'none'";
      return 'script-src ' + s([...scripts, ...mapped]) + '; style-src ' + s(styles) + "; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'self'";
    }`;
    // The same on the fixed pages derivePolicy pins: the browser's parser
    // finds the scripts and styles it found, and no others.
    const differ = [];
    for (const [name, input, want] of pinnedPages) {
      const dom = await send('Runtime.evaluate', { awaitPromise: true, returnByValue: true, expression: `(${fromDom})('https://example.raw.icp0.io/site/r/', ${JSON.stringify(input)})` });
      if (dom.result?.value !== want) differ.push(`${name}: dom ${dom.result?.value ?? JSON.stringify(dom.exceptionDetails)}`);
    }
    for (const d of differ) console.log('        ' + d);
    console.log(`${differ.length ? 'FAIL' : 'PASS'}  derivePolicy agrees with the browser's parser on ${pinnedPages.length - differ.length}/${pinnedPages.length} fixed pages it pins`);
    if (differ.length) process.exitCode = 1;
    for (const repo of process.argv.includes('--offline') ? [] : ['ic-git', 'ic-vote']) {
      const url = `https://${Verifier.DEFAULTS.canister}.raw.icp0.io/site/${repo}/`;
      const dom = (await send('Runtime.evaluate', { awaitPromise: true, returnByValue: true, expression: `(${fromDom})(${JSON.stringify(url)})` }));
      const mine = await Verifier.derivePolicy(new Uint8Array(await (await fetch(url, { cache: 'no-store' })).arrayBuffer()), url)
        .catch(e => /external stylesheet/.test(e.message) ? 'refused: external stylesheet' : Promise.reject(e));
      const agree = dom.result?.value === mine;
      console.log(`${agree ? 'PASS' : 'FAIL'}  derivePolicy agrees with the browser's parser on live ${repo}${agree ? '' : `\n        core: ${mine}\n        dom:  ${dom.result?.value ?? JSON.stringify(dom.exceptionDetails)}`}`);
      if (!agree) process.exitCode = 1;
    }
    ws.close();
  } finally {
    const exited = new Promise(r => chrome.once('exit', r));
    chrome.kill();
    await exited;
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
}
