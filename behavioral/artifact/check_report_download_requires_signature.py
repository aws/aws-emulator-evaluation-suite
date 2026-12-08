"""report-download-requires-signature."""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "report-download-requires-signature"
GROUP = "negative-classes"
SERVICES = ["artifact"]

#: The <Message> S3 returns for a SigV4 presigned URL that lacks one of its query parameters.
_MISSING_QUERY_AUTH_MESSAGE = (
    "Query-string authentication version 4 requires the X-Amz-Algorithm, X-Amz-Credential, "
    "X-Amz-Signature, X-Amz-Date, X-Amz-SignedHeaders, and X-Amz-Expires parameters."
)


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:data",
    "dp:endpoint",
    "cap:unclassified",
)
def run(ctx) -> None:
    """The presigned document URL GetReport issues for a published report refuses a GET whose SigV4
    query signature has been stripped, and serves the report document (a PDF) when intact.

    Reference: https://docs.aws.amazon.com/artifact/latest/APIReference/API_GetReport.html
    """
    art = ctx.client("artifact")

    report = _find_report(
        ctx,
        lambda r: r.get("acceptanceType") == "PASSTHROUGH"
        and r.get("state") == "PUBLISHED"
        and r.get("uploadState") in (None, "COMPLETE"),
    )
    if report is None:
        raise AssertionError(
            "no PASSTHROUGH/PUBLISHED report with a ready (absent-or-COMPLETE) uploadState found "
            "in the first 1000 catalog entries; cannot exercise the report download flow"
        )

    # download path: GetTermForReport -> GetReport returns a presigned S3 GET documentPresignedUrl
    term = art.get_term_for_report(reportId=report["id"])
    assert term.get("termToken"), "GetTermForReport returned no termToken"
    url = art.get_report(reportId=report["id"], termToken=term["termToken"]).get(
        "documentPresignedUrl"
    )
    assert url and url.startswith("https://"), (
        f"GetReport must return documentPresignedUrl as an absolute https presigned URL, got "
        f"{_url_origin(url)}"
    )

    # NEGATIVE: drop only the X-Amz-Signature pair; every other byte of the URL is unchanged.
    unsigned = _strip_query_signature(url)
    code, err, msg = _expect_refused(ctx, unsigned, method="GET")
    assert code == 400, (
        f"a GET of the report document URL with X-Amz-Signature removed returned HTTP {code}; "
        "S3 refuses a presigned URL missing its signature with 400"
    )
    assert err == "AuthorizationQueryParametersError", (
        f"a GET of the report document URL with X-Amz-Signature removed returned S3 error code "
        f"{err!r}, expected AuthorizationQueryParametersError"
    )
    assert msg == _MISSING_QUERY_AUTH_MESSAGE, (
        f"a GET of the report document URL with X-Amz-Signature removed returned S3 error message "
        f"{msg!r}, expected {_MISSING_QUERY_AUTH_MESSAGE!r}"
    )

    # POSITIVE CONTROL: the intact URL serves 200 and a real PDF document.
    status, body = _fetch(ctx, url, method="GET", read_limit=4096)
    assert status == 200, f"the intact document URL returned HTTP {status}, expected 200"
    assert body.startswith(b"%PDF-"), (
        f"the intact document URL did not serve a PDF (first bytes={body[:16]!r})"
    )


def _find_report(ctx, predicate, max_items: int = 1000):
    art = ctx.client("artifact")
    token = None
    seen = 0
    while seen < max_items:
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        resp = art.list_reports(**kwargs)
        for r in resp.get("reports", []):
            seen += 1
            if predicate(r):
                return r
        token = resp.get("nextToken")
        if not token:
            break
    return None


def _strip_query_signature(url: str) -> str:
    """Remove the single X-Amz-Signature query pair by string surgery, without re-encoding."""
    base, sep, query = url.partition("?")
    assert sep, (
        f"the documentPresignedUrl from {_url_origin(url)} has no query string to strip a "
        "signature from"
    )
    pairs = query.split("&")
    kept = [p for p in pairs if p.partition("=")[0] != "X-Amz-Signature"]
    assert len(pairs) - len(kept) == 1, (
        f"expected exactly one X-Amz-Signature pair in the documentPresignedUrl, found "
        f"{len(pairs) - len(kept)}"
    )
    return base + "?" + "&".join(kept)


def _url_origin(url) -> str:
    """scheme://host of a URL, for failure messages; never the presigned query or path."""
    if not url:
        return repr(url)
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}"


def _ssl_context(verify):
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str, *, method: str = "GET", headers=None, body=None, read_limit=None,
           timeout_s: float = 60.0):
    target, route = ctx.endpoint_route(url)
    merged = dict(route)
    if headers:
        merged.update(headers)
    req = urllib.request.Request(target, method=method, headers=merged, data=body)
    _ctxt = _ssl_context(ctx.http_verify)
    with urllib.request.urlopen(req, timeout=timeout_s, context=_ctxt) as resp:
        return resp.status, (resp.read(read_limit) if read_limit else resp.read())


def _expect_refused(ctx, url: str, *, method: str = "GET", headers=None, body=None):
    """Return (HTTP status, S3 error <Code>, <Message>) of a refused request; fail on success."""
    try:
        status, _ = _fetch(ctx, url, method=method, headers=headers, body=body)
    except urllib.error.HTTPError as exc:
        err = exc.read(8192)
        code = re.search(rb"<Code>([^<]*)</Code>", err)
        msg = re.search(rb"<Message>([^<]*)</Message>", err)
        return (
            exc.code,
            code.group(1).decode() if code else None,
            msg.group(1).decode() if msg else None,
        )
    raise AssertionError(f"expected the unsigned report download to be refused, got HTTP {status}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
