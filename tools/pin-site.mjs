#!/usr/bin/env node
// Make a built site run whole under the extensions' pinned policy
// (docs/EXTENSION.md, "Building a site to be checked"). The policy admits
// a script only by a hash it pins: an external one by its `integrity`. A
// modern build loads most of its code later, by import() or by a loader
// adding <script> tags, and its pages give none of those files an
// integrity, so the extensions refuse such a page. This rewrites every
// .html file of a build, in place, so that every file the page can load
// is pinned:
//
//   1. An import map gives the integrity of every .js file of the build.
//      A module loaded by import(), or imported by one, takes its
//      integrity from there; core 1.4.0 pins each.
//   2. Every <script src>, <link rel=modulepreload> and
//      <link rel=preload as=script> naming a file of the build gets that
//      file's integrity; a preload of a stylesheet of the build goes.
//   3. Every stylesheet of the build goes inline, as a <style> naming the
//      file it came from (data-href), its relative url()s made absolute:
//      no policy can pin an external stylesheet. All of them, in every
//      page: a page may add another page's stylesheet when it navigates.
//   4. A short script, first in the page, for loaders that add classic
//      <script> tags (webpack, so Next.js) or stylesheet links: a <script>
//      or script preload naming a file of the build gets its integrity
//      from the import map as it is inserted, and a stylesheet link (or a
//      preload of one) of the build, already inline, is not inserted but
//      reported loaded.
//
// Nothing else of the page or the build changes, and a file the build does
// not hold gets nothing: the policy still refuses it. Run it on the build
// output before committing it, and commit the result.
//
//   node tools/pin-site.mjs <dist>
//
// Needs node 18; nothing else.

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

// The script for loaders. It reads the import map when a script is first
// inserted, and it changes nothing for a node that is not one of the
// build's own scripts or stylesheets.
export const HOOK = `<script>(function () {
  var map = null;
  function integrityOf(url) {
    if (map === null) {
      map = {};
      var m = document.querySelector('script[type="importmap"]');
      try { map = JSON.parse(m.textContent).integrity || {}; } catch (e) {}
    }
    var u = new URL(url, document.baseURI);
    return u.origin === location.origin ? map[u.pathname] : undefined;
  }
  function inline(href) {
    var u = new URL(href, document.baseURI);
    if (u.origin !== location.origin) return false;
    var s = document.querySelectorAll('style[data-href]');
    for (var i = 0; i < s.length; i++) if (s[i].getAttribute('data-href') === u.pathname) return true;
    return false;
  }
  function take(node) {
    var script = node instanceof HTMLScriptElement && node.src;
    var preload = node instanceof HTMLLinkElement && node.href
      && (node.rel === 'modulepreload' || (node.rel === 'preload' && node.as === 'script'));
    if ((script || preload) && !node.integrity) {
      var sum = integrityOf(script ? node.src : node.href);
      if (sum) node.integrity = sum;
    }
    var sheet = node instanceof HTMLLinkElement && node.href
      && (node.rel === 'stylesheet' || (node.rel === 'preload' && node.as === 'style'));
    if (sheet && inline(node.href)) {
      setTimeout(function () { node.dispatchEvent(new Event('load')); });
      return false;
    }
    return true;
  }
  var P = Node.prototype, append = P.appendChild, before = P.insertBefore;
  P.appendChild = function (n) { return take(n) ? append.call(this, n) : n; };
  P.insertBefore = function (n, r) { return take(n) ? before.call(this, n, r) : n; };
  ['append', 'prepend'].forEach(function (k) {
    var f = Element.prototype[k];
    Element.prototype[k] = function () { return f.apply(this, [].filter.call(arguments, function (n) { return !(n instanceof Node) || take(n); })); };
  });
})();</script>`;
// Pins the build at `dist`, in place; returns what it did.
export function pinSite(dist) {
  const walk = (d) => readdirSync(d).flatMap((n) => {
    const p = join(d, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
  const files = walk(dist);
  const urlOf = (p) => '/' + relative(dist, p).split(sep).map(encodeURIComponent).join('/');
  const sri = (bytes) => 'sha384-' + createHash('sha384').update(bytes).digest('base64');

  // Every script of the build, by the URL path the page asks for it at.
  const integrity = {};
  for (const p of files.filter((f) => /\.m?js$/.test(f))) integrity[urlOf(p)] = sri(readFileSync(p));

  // Every stylesheet of the build, inline, its relative url()s absolute.
  // Text that would end the <style> early, or an @import, which no policy
  // admits, stops the run: such a sheet cannot be inlined as it is.
  const styles = files.filter((f) => f.endsWith('.css')).sort().map((p) => {
    const at = new URL('https://x' + urlOf(p));
    const css = readFileSync(p, 'utf8')
      .replace(/url\(\s*(['"]?)(?!data:|[a-z][a-z0-9+.-]*:|\/|#)([^'")]+)\1\s*\)/gi, (_, q, u) => `url(${q}${new URL(u, at).pathname}${q})`);
    if (/<\/style/i.test(css)) throw new Error(`${urlOf(p)} holds "</style", which would end it inline`);
    if (/@import/i.test(css)) throw new Error(`${urlOf(p)} holds an @import, which the pinned policy refuses`);
    return `<style data-href="${urlOf(p)}">${css}</style>`;
  });

  const MAP = `<script type="importmap">${JSON.stringify({ integrity })}</script>`;

  const attr = (tag, name) => (tag.match(new RegExp(`\\s${name}\\s*=\\s*"([^"]*)"`, 'i')) || [])[1];
  let pages = 0, pinned = 0;
  for (const p of files.filter((f) => f.endsWith('.html'))) {
    let html = readFileSync(p, 'utf8');
    if (html.includes('<script type="importmap">')) throw new Error(`${relative(dist, p)} already has an import map: pinned already, or the build's own`);
    const base = 'https://x' + urlOf(p);
    const pin = (tag, ref) => {
      if (/\sintegrity\s*=/i.test(tag)) return tag;
      const value = attr(tag, ref);
      if (value === undefined) return tag;
      const u = new URL(value, base);
      const sum = u.host === 'x' ? integrity[u.pathname] : undefined;
      if (!sum) return tag;
      pinned++;
      return tag.replace(/\s*\/?>$/, (end) => ` integrity="${sum}"${end}`);
    };
    // The build's stylesheet links go: every sheet is inline below.
    html = html.replace(/<link\b[^>]*\srel\s*=\s*"stylesheet"[^>]*>/gi, (tag) => {
      const href = attr(tag, 'href');
      return href && new URL(href, base).host === 'x' ? '' : tag;
    });
    html = html.replace(/<script\b[^>]*\ssrc\s*=\s*"[^"]*"[^>]*>/gi, (t) => pin(t, 'src'));
    html = html.replace(/<link\b[^>]*\srel\s*=\s*"modulepreload"[^>]*>/gi, (t) => pin(t, 'href'));
    html = html.replace(/<link\b[^>]*\srel\s*=\s*"preload"[^>]*>/gi, (t) => {
      const as = (attr(t, 'as') || '').toLowerCase(), href = attr(t, 'href');
      if (as === 'script') return pin(t, 'href');
      return as === 'style' && href && new URL(href, base).host === 'x' ? '' : t;
    });
    const head = html.search(/<head\b[^>]*>/i);
    if (head === -1) throw new Error(`${relative(dist, p)} has no <head>`);
    const at = html.indexOf('>', head) + 1;
    html = html.slice(0, at) + HOOK + MAP + styles.join('') + html.slice(at);
    writeFileSync(p, html);
    pages++;
  }
  return { pages, scripts: Object.keys(integrity).length, pinned, styles: styles.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const dist = process.argv[2];
  if (!dist || !statSync(dist, { throwIfNoEntry: false })?.isDirectory()) {
    console.error('usage: node tools/pin-site.mjs <dist>');
    process.exit(2);
  }
  const r = pinSite(dist);
  console.log(`pinned ${r.pages} pages: ${r.scripts} scripts in the import map, ${r.pinned} tags given an integrity, ${r.styles} stylesheets inline`);
}
