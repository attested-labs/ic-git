//! The certification both servers of a site use (HTTP certification v2,
//! ic-http-certification): the expressions, the requests and responses
//! they hash, and the header that carries the certificate. What each
//! certifies, and for which hosts, is theirs: the git canister's
//! certify.rs, the site host's canisters/site.

use ic_certification::HashTree;
use ic_dev_kit_rs::http::HttpResponse;
use ic_http_certification::{
    DefaultCelBuilder, DefaultFullCelExpression, DefaultResponseCertification, DefaultResponseOnlyCelExpression,
    HttpCertification, HttpRequest as CertRequest, HttpResponse as CertResponse, Method, StatusCode,
    CERTIFICATE_EXPRESSION_HEADER_NAME,
};

/// The response headers the git canister's certificates cover: what a
/// client reads. The body and the status are always covered.
/// `Content-Range` places a chunk's bytes in the whole (`crate::CHUNK`):
/// a gateway that reads it uncertified could be made to put a chunk where
/// another belongs. `X-Content-Type-Options` is the `nosniff` every one
/// of its answers carries since 2026-12 (`crate::headers::DEFAULTS`):
/// certified, so that a replica cannot leave it off and have a browser
/// take a file for a type its content type does not say. A reader of a
/// certificate takes the list from the expression each answer carries
/// (core/verifier.js `certifiedGet`, the gateways), so a header added
/// here needs nothing of them.
pub const CERTIFIED_HEADERS: [&str; 9] = [
    "Content-Type",
    "Cache-Control",
    "Location",
    "X-Ic-Git-Repo",
    "X-Ic-Git-Commit",
    "X-Ic-Git-Path",
    "Content-Security-Policy",
    "Content-Range",
    "X-Content-Type-Options",
];

/// The methods an entry with the request in its hash is made for.
pub const METHODS: [&str; 2] = ["GET", "HEAD"];

/// The expression that covers the response alone, with `headers`.
pub fn response_only(headers: &[&'static str]) -> DefaultResponseOnlyCelExpression<'static> {
    DefaultCelBuilder::response_only_certification()
        .with_response_certification(DefaultResponseCertification::certified_response_headers(headers.to_vec()))
        .build()
}

/// The expression that covers the request's method and `request_headers`
/// too (`host` for an answer bound to a host, `range` for a chunk past
/// the first).
pub fn full(request_headers: &[&'static str], headers: &[&'static str]) -> DefaultFullCelExpression<'static> {
    DefaultCelBuilder::full_certification()
        .with_request_headers(request_headers.to_vec())
        .with_response_certification(DefaultResponseCertification::certified_response_headers(headers.to_vec()))
        .build()
}

/// The response as the certification hashes it.
pub fn cert_response(res: &HttpResponse) -> CertResponse<'_> {
    CertResponse::builder()
        .with_status_code(StatusCode::from_u16(res.status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .with_headers(res.headers.clone())
        .with_body(res.body.as_slice())
        .build()
}

/// The request an entry with the request in its hash is made for.
pub fn request(method: &str, path: &str, headers: Vec<(String, String)>) -> CertRequest<'static> {
    CertRequest::builder()
        .with_method(Method::from_bytes(method.as_bytes()).unwrap_or(Method::GET))
        .with_url(path.to_string())
        .with_headers(headers)
        .build()
}

/// The `Range` the verifying gateway sends for the chunk at byte `start`.
pub fn range_header(start: usize) -> (String, String) {
    ("range".to_string(), format!("bytes={start}-"))
}

/// The certification of a response under a response-only expression:
/// `None` only for a response without the expression header.
pub fn certify_response(cel: &DefaultResponseOnlyCelExpression<'static>, res: &HttpResponse, body_hash: Option<[u8; 32]>) -> Option<HttpCertification> {
    HttpCertification::response_only(cel, &cert_response(res), body_hash).ok()
}

/// The certification of a response to `req` under a full expression.
pub fn certify_full(cel: &DefaultFullCelExpression<'static>, req: &CertRequest, res: &HttpResponse, body_hash: Option<[u8; 32]>) -> Option<HttpCertification> {
    HttpCertification::full(cel, req, &cert_response(res), body_hash).ok()
}

/// The header naming what a response's certificate covers: part of the
/// response before it is hashed.
pub fn expression_header(text: &str) -> (String, String) {
    (CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(), text.to_string())
}

/// `res` with `text` as its expression, in place of any it had.
pub fn set_expression(res: &mut HttpResponse, text: &str) {
    res.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(CERTIFICATE_EXPRESSION_HEADER_NAME));
    res.headers.push(expression_header(text));
}

/// The IC-Certificate header: the certificate, the witness and the
/// expression path, each CBOR then base64, as the gateway reads them.
pub fn certificate_header(cert: &[u8], tree: &HashTree, expr_path: &[String]) -> (String, String) {
    use ic_http_certification::utils::{build_v2_certificate_header_value, cbor_encode_to_base64};
    (
        ic_http_certification::CERTIFICATE_HEADER_NAME.to_string(),
        build_v2_certificate_header_value(cert, tree, &cbor_encode_to_base64(&expr_path)),
    )
}
