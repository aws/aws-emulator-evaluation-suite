"""signed-report-download-returns-the-report."""

from __future__ import annotations

import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "signed-report-download-returns-the-report"
GROUP = "data-plane"
SERVICES = ["artifact"]


@tags("axis:happy-path", "concern:data-plane", "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """For a published report, the termToken from GetTermForReport exchanged through GetReport
    yields a presigned document URL whose intact download is a real PDF document.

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

    status, ctype, body = _fetch_document(ctx, url)
    assert status == 200, f"the intact document URL returned HTTP {status}, expected 200"
    assert ctype == "application/pdf", f"expected Content-Type application/pdf, got {ctype!r}"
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


def _fetch_document(ctx, url: str, timeout_s: float = 60.0):
    target, route = ctx.endpoint_route(url)
    req = urllib.request.Request(target, method="GET", headers=dict(route))
    _ctxt = _ssl_context(ctx.http_verify)
    with urllib.request.urlopen(req, timeout=timeout_s, context=_ctxt) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read(4096)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
