#!/usr/bin/env python3
"""A stand-in for the two DNS-over-HTTPS resolvers the authority asks for
a domain's proof (crates/authority/src/dns_proof.rs), for the local e2e,
whose build names it in their place (IC_GIT_DOH). GET /a answers as
dns.google does, a TXT record's text bare, and /b as cloudflare-dns.com
does, the text quoted. What each holds is read from a JSON file on every
request, {"a": {"<name>": ["<text>", ...]}, "b": {...}}, so the e2e
changes a record by writing the file again; a name it does not hold is
answered as one that does not exist (status 3). Each name asked is
appended to a log, "<a|b> <name>" a line.

Usage: tools/e2e-dns.py <port> <records.json> <asked.log>
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT, RECORDS, ASKED = int(sys.argv[1]), sys.argv[2], sys.argv[3]


def quoted(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Resolver(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        which = url.path.strip("/")
        name = parse_qs(url.query).get("name", [""])[0]
        with open(ASKED, "a") as log:
            log.write(f"{which} {name}\n")
        try:
            with open(RECORDS) as f:
                held = json.load(f).get(which, {})
        except (OSError, ValueError):
            held = {}
        question = [{"name": name, "type": 16}]
        texts = held.get(name)
        if texts is None:
            answer = {"Status": 3, "Question": question}
        else:
            data = (lambda t: t) if which == "a" else quoted
            answer = {
                "Status": 0,
                "Question": question,
                "Answer": [{"name": name, "type": 16, "TTL": 300, "data": data(t)} for t in texts],
            }
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("content-type", "application/dns-json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Resolver).serve_forever()
