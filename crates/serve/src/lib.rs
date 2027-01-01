//! How an ic-git site is answered and certified, wherever it is served
//! from: the git canister's `/site/` (crates/git site.rs, certify.rs) and
//! a site host, a canister of one site (canisters/site,
//! docs/LARGE_SITES.md section 1). One set of rules for both, so a
//! verifier checks an answer the same way at either: the same content
//! types, the same chunks of a large file, the same provenance headers
//! (`X-Ic-Git-Repo`, `X-Ic-Git-Commit`, `X-Ic-Git-Path`), the same
//! certification expressions.

pub mod cert;
pub mod headers;
pub mod host;

use ic_dev_kit_rs::http::HttpResponse;

/// Stay under the ~2 MiB ingress reply limit with headroom for headers.
/// A larger blob is answered in chunks of this size (`CHUNK`).
pub const MAX_BODY: usize = 1_900_000;

/// The chunk a blob past `MAX_BODY` is answered in, as the verifying
/// gateway reads it: the first chunk with status 206 and its
/// `Content-Range` to a request without `Range`, and each next one to a
/// request with `Range: bytes=<n>-`, `n` where the last ended, each
/// certified on its own (DFINITY's asset certification answers the same
/// way, dfinity/response-verification ic-asset-certification). A site
/// host stores a body in pieces of this size, so a chunk is one read.
pub const CHUNK: usize = MAX_BODY;

/// The most chunks the verifying gateway reads for one answer: past
/// this a file cannot be served whole through it.
pub const MAX_CHUNKS: usize = 1_000;

/// The largest object the git canister holds, inflated (pack.rs
/// `MAX_OBJECT`, which is this), and so the largest blob a site host
/// takes. A site host checks a blob's git id in the update that completes
/// it, over the blob whole, as the git canister's push checks an object:
/// a blob this size fits one message's instructions, one of `MAX_CHUNKS`
/// chunks would not. Raising it needs the id hashed across updates.
pub const MAX_OBJECT: u64 = 64 << 20;

/// The page of a site's bundle that answers every miss, with status 200,
/// where it has one: `200.html` at the bundle's root, of at most
/// `MAX_BODY` bytes (the convention of static hosts that serve
/// single-page apps). Without one, a miss is the 404.
pub const FALLBACK_PAGE: &str = "200.html";

/// The file at a bundle's root that names the headers its answers carry
/// at a site host (`headers`), in the form static hosts read
/// (Netlify's and Cloudflare Pages' `_headers`). It is not served.
pub const HEADERS_FILE: &str = "_headers";

pub const REPO_HEADER: &str = "X-Ic-Git-Repo";
pub const COMMIT_HEADER: &str = "X-Ic-Git-Commit";
pub const PATH_HEADER: &str = "X-Ic-Git-Path";

/// How many chunks a body of `len` bytes is answered in: one for a body
/// answered whole.
/// A request's path as the IC's verifying gateway reads it, to find the
/// certificate it checks the answer against: the URL's path, without its
/// query, percent-decoded (ic-http-certification `HttpRequest::get_path`).
/// A page is looked up by this path too, so `/a%5Bb%5D/c.js` is the file
/// `a[b]/c.js`, certified at `/a[b]/c.js`; a browser asks for such a file
/// encoded (Next.js names its dynamic routes' folders so). A path that
/// does not decode (an escape of bytes that are not UTF-8) is kept as it
/// came: no page has it, and the gateway refuses the request.
pub fn request_path(url: &str) -> std::borrow::Cow<'_, str> {
    let path = ic_dev_kit_rs::http::extract_path(url);
    urlencoding::decode(path).unwrap_or(std::borrow::Cow::Borrowed(path))
}

pub fn chunk_count(len: usize) -> usize {
    if len > MAX_BODY {
        len.div_ceil(CHUNK)
    } else {
        1
    }
}

/// The bytes of a body of `len` that chunk `i` holds.
pub fn chunk_span(len: usize, i: usize) -> core::ops::Range<usize> {
    let start = (i * CHUNK).min(len);
    start..(start + CHUNK).min(len)
}

/// The chunk a request asks for by its `Range` header: `bytes=<n>-`
/// exactly, as the verifying gateway asks for each chunk after the first,
/// with `n` a whole number of chunks past 0 (no leading zero, no end).
/// Anything else (no header, another form, an offset inside a chunk) is
/// the first chunk's request: what a blob answered whole ignores, and
/// what the first chunk is certified for, with no `Range` in its hash. One
/// parse for the routers and for the certifiers' lookups, so what is
/// certified for a request is what is served to it.
pub fn chunk_asked(range: Option<&str>) -> usize {
    let Some(n) = range.and_then(|r| r.strip_prefix("bytes=")).and_then(|r| r.strip_suffix('-')) else {
        return 0;
    };
    if n.is_empty() || n.len() > 12 || !n.bytes().all(|b| b.is_ascii_digit()) || n.starts_with('0') {
        return 0;
    }
    match n.parse::<usize>() {
        Ok(n) if n % CHUNK == 0 => n / CHUNK,
        _ => 0,
    }
}

/// The content type of a file by its name.
pub fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "txt" | "md" => "text/plain; charset=utf-8",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "otf" => "font/otf",
        "ttf" => "font/ttf",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

/// A response with the content type and the no-cache header every site
/// answer carries (and every git and `/api` answer of the git canister).
pub fn response(status_code: u16, content_type: &str, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status_code,
        headers: vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Cache-Control".to_string(), "no-cache".to_string()),
        ],
        body,
        upgrade: None,
        streaming_strategy: None,
    }
}

/// The answer with a file of a bundle, whole or chunk `chunk` of it
/// (`body` is then that chunk's bytes, of a file of `len`): 200, or 206
/// with the `Content-Range` that places the chunk in the file (which is
/// certified: the gateway places the chunk's bytes by it).
pub fn file_answer(path: &str, len: usize, chunk: usize, body: Vec<u8>) -> HttpResponse {
    if chunk_count(len) == 1 {
        return response(200, content_type(path), body);
    }
    let span = chunk_span(len, chunk);
    let mut res = response(206, content_type(path), body);
    res.headers.push(("Content-Range".to_string(), format!("bytes {}-{}/{len}", span.start, span.end - 1)));
    res
}

/// The provenance binding a verifier checks against the registry. Path
/// is the file's location in the commit's tree (site root and index.html
/// applied), so `git show <commit>:<path>` reproduces the body, whole or
/// chunk by chunk.
pub fn provenance(mut res: HttpResponse, repo: &str, commit_hex: &str, path: String) -> HttpResponse {
    res.headers.push((REPO_HEADER.to_string(), repo.to_string()));
    res.headers.push((COMMIT_HEADER.to_string(), commit_hex.to_string()));
    res.headers.push((PATH_HEADER.to_string(), path));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_path_is_read_as_the_gateway_reads_it() {
        assert_eq!(request_path("/a%5Bb%5D/c.js?x=%5B"), "/a[b]/c.js");
        assert_eq!(request_path("/a%20b"), "/a b");
        assert_eq!(request_path("/plain/path"), "/plain/path");
        assert_eq!(request_path("/%FF"), "/%FF", "not UTF-8: kept as it came");
    }

    #[test]
    fn chunks_cover_a_body_once() {
        assert_eq!(chunk_count(0), 1);
        assert_eq!(chunk_count(MAX_BODY), 1);
        assert_eq!(chunk_count(MAX_BODY + 1), 2);
        let len = 3 * CHUNK + 5;
        assert_eq!(chunk_count(len), 4);
        let spans: Vec<_> = (0..4).map(|i| chunk_span(len, i)).collect();
        assert_eq!(spans[0], 0..CHUNK);
        assert_eq!(spans[3], 3 * CHUNK..len);
        assert_eq!(chunk_span(len, 9), len..len);
    }

    #[test]
    fn the_range_the_gateway_sends() {
        assert_eq!(chunk_asked(None), 0);
        assert_eq!(chunk_asked(Some(&format!("bytes={CHUNK}-"))), 1);
        assert_eq!(chunk_asked(Some(&format!("bytes={}-", 3 * CHUNK))), 3);
        assert_eq!(chunk_asked(Some("bytes=5-")), 0, "inside a chunk");
        assert_eq!(chunk_asked(Some("bytes=0-")), 0);
        assert_eq!(chunk_asked(Some(&format!("bytes=0{CHUNK}-"))), 0, "a leading zero");
        assert_eq!(chunk_asked(Some(&format!("bytes={CHUNK}-{}", 2 * CHUNK))), 0, "an end");
    }

    #[test]
    fn a_chunk_names_its_place() {
        let len = CHUNK + 10;
        let res = file_answer("a/app.js", len, 1, vec![0; 10]);
        assert_eq!(res.status_code, 206);
        let range = res.headers.iter().find(|(k, _)| k == "Content-Range").map(|(_, v)| v.as_str());
        assert_eq!(range, Some(format!("bytes {CHUNK}-{}/{len}", len - 1).as_str()));
        let whole = file_answer("index.html", 3, 0, b"<p>".to_vec());
        assert_eq!(whole.status_code, 200);
        assert!(whole.headers.iter().all(|(k, _)| k != "Content-Range"));
        assert_eq!(content_type("x/FONT.WOFF2"), "font/woff2");
    }
}
