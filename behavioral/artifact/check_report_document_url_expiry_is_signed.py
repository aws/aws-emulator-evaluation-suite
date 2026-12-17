"""report-document-url-expiry-is-signed."""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "report-document-url-expiry-is-signed"
GROUP = "auth"
SERVICES = ["artifact"]

#: S3's static <Message> for a SigV4 request whose signature does not verify.
_BAD_SIGNATURE_MESSAGE = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)
_EXPECTED_EXPIRES_S = 899
_AMZ_DATE = re.compile(r"^\d{8}T\d{6}Z$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_KEY_ID = re.compile(r"^[A-Z0-9]{16,128}$")


@tags("axis:rejection", "concern:negative-classes", "plane:data", "dp:endpoint", "cap:unclassified")
def run(ctx) -> None:
    """The report document URL GetReport returns is a SigV4 query-signed S3 GET with an 899 s
    X-Amz-Expires and an s3/aws4_request scope of its signing day; the lifetime is signed, so one
    second more is refused with 403 SignatureDoesNotMatch while the URL as issued serves the PDF.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-query-string-auth.html
    """
    art = ctx.client("artifact")
    report_id = _published_report_id(art)

    term = art.get_term_for_report(reportId=report_id)
    term_token = term.get("termToken")
    assert isinstance(term_token, str) and re.fullmatch(r"[a-zA-Z0-9_\-\s]{1,256}", term_token), (
        f"GetTermForReport returned a termToken of type {type(term_token).__name__} that does not "
        "match the GetReport termToken pattern"
    )
    url = art.get_report(reportId=report_id, termToken=term_token).get("documentPresignedUrl")
    assert isinstance(url, str) and url.startswith("https://"), (
        f"GetReport returned documentPresignedUrl {_origin(url)}, expected an https URL"
    )

    params = _query_values(url)
    assert params.get("X-Amz-Algorithm") == "AWS4-HMAC-SHA256", (
        f"X-Amz-Algorithm is {params.get('X-Amz-Algorithm')!r}, expected 'AWS4-HMAC-SHA256'"
    )
    expires = params.get("X-Amz-Expires", "")
    assert expires == str(_EXPECTED_EXPIRES_S), (
        f"X-Amz-Expires is {expires!r}, expected {_EXPECTED_EXPIRES_S!r} seconds"
    )

    amz_date = params.get("X-Amz-Date", "")
    assert _AMZ_DATE.fullmatch(amz_date), f"X-Amz-Date {amz_date!r} is not YYYYMMDDTHHMMSSZ"

    scope = urllib.parse.unquote(params.get("X-Amz-Credential", "")).split("/")
    assert len(scope) == 5, f"X-Amz-Credential has {len(scope)} '/'-separated parts, expected 5"
    key_id, scope_date, scope_region, scope_service, scope_end = scope
    assert _KEY_ID.fullmatch(key_id), (
        f"the X-Amz-Credential key id ({len(key_id)} chars) is not an access key id shape"
    )
    assert scope_date == amz_date[:8], (
        f"credential scope date {scope_date!r} differs from the X-Amz-Date day {amz_date[:8]!r}"
    )
    assert _REGION.fullmatch(scope_region), (
        f"credential scope Region {scope_region!r} is not a Region code"
    )
    assert (scope_service, scope_end) == ("s3", "aws4_request"), (
        f"credential scope ends {scope_service!r}/{scope_end!r}, expected 's3'/'aws4_request'"
    )

    # NEGATIVE: only the X-Amz-Expires value changes, by string surgery, one second longer.
    longer = _replace_query_value(url, "X-Amz-Expires", str(int(expires) + 1))
    status, code, message = _refusal(ctx, longer)
    assert (status, code, message) == (403, "SignatureDoesNotMatch", _BAD_SIGNATURE_MESSAGE), (
        f"the document URL with X-Amz-Expires raised by one second answered HTTP {status} "
        f"{code!r} {message!r}, expected 403 'SignatureDoesNotMatch' {_BAD_SIGNATURE_MESSAGE!r}"
    )

    # POSITIVE CONTROL: the URL exactly as issued still serves the report document.
    status, ctype, head = _download(ctx, url)
    assert status == 200, f"the document URL as issued answered HTTP {status}, expected 200"
    assert ctype == "application/pdf", f"the document Content-Type is {ctype!r}"
    assert head.startswith(b"%PDF-"), f"the document body starts {head[:8]!r}, not a PDF header"


def _published_report_id(art) -> str:
    """The id of the first downloadable report in the catalog: published, passthrough, uploaded."""
    token = None
    for _ in range(10):
        page = art.list_reports(maxResults=100, **({"nextToken": token} if token else {}))
        for rep in page.get("reports", []):
            if (
                rep.get("state") == "PUBLISHED"
                and rep.get("acceptanceType") == "PASSTHROUGH"
                and rep.get("uploadState") in (None, "COMPLETE")
            ):
                rid = rep.get("id", "")
                assert re.fullmatch(r"report-[a-zA-Z0-9]{16}", rid), (
                    f"ListReports returned report id {rid!r} outside the report-<16> pattern"
                )
                return rid
        token = page.get("nextToken")
        if not token:
            break
    raise AssertionError(
        "ListReports lists no PUBLISHED PASSTHROUGH report with its upload complete"
    )


def _query_values(url: str) -> dict:
    """The raw (still percent-encoded) value of each query parameter, keyed by name."""
    query = url.partition("?")[2]
    return dict(pair.partition("=")[::2] for pair in query.split("&") if pair)


def _replace_query_value(url: str, name: str, value: str) -> str:
    base, _, query = url.partition("?")
    pairs = query.split("&")
    hits = [i for i, p in enumerate(pairs) if p.partition("=")[0] == name]
    assert len(hits) == 1, f"the document URL carries {len(hits)} {name} parameters, expected 1"
    pairs[hits[0]] = f"{name}={value}"
    return base + "?" + "&".join(pairs)


def _origin(url) -> str:
    """scheme://host only, so no signed query reaches a failure message."""
    if not isinstance(url, str):
        return repr(url)
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}"


def _open(ctx, url: str):
    import ssl

    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target, method="GET", headers=dict(headers))
    timeout_s = max(5.0, min(60.0, (ctx.time_left() or 900.0) - 5))
    return urllib.request.urlopen(req, timeout=timeout_s, context=tls)


def _download(ctx, url: str):
    with _open(ctx, url) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read(4096)


def _refusal(ctx, url: str):
    """(HTTP status, S3 error Code, Message) of a refused GET; an admitted GET fails the check."""
    try:
        with _open(ctx, url) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read(8192)
        code = re.search(rb"<Code>([^<]*)</Code>", body)
        msg = re.search(rb"<Message>([^<]*)</Message>", body)
        return (
            exc.code,
            code.group(1).decode() if code else None,
            msg.group(1).decode() if msg else None,
        )
    raise AssertionError(f"the tampered document URL was admitted with HTTP {status}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
