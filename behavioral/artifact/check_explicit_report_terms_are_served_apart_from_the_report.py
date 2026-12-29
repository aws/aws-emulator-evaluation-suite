"""explicit-report-terms-are-served-apart-from-the-report."""
from __future__ import annotations

import hashlib
import ssl
import urllib.request

from behavioral_harness import tags

CHECK = "explicit-report-terms-are-served-apart-from-the-report"
GROUP = "data-plane"
SERVICES = ["artifact"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _explicit_report(ctx, art) -> str:
    """Id of the first published report whose download needs its terms accepted explicitly."""
    kwargs: dict = {"maxResults": 50}
    while True:
        page = art.list_reports(**kwargs)
        for summary in page.get("reports", []):
            if summary.get("state") == "PUBLISHED" and summary.get("acceptanceType") == "EXPLICIT":
                return summary["id"]
        nxt = page.get("nextToken")
        left = ctx.time_left()
        if not nxt or (left is not None and left < 60.0):
            raise AssertionError("the report catalogue lists no PUBLISHED EXPLICIT report")
        kwargs["nextToken"] = nxt


def _fetch(ctx, presigned: str) -> tuple[int, str, bytes]:
    """(status, content type, body) of one GET of an issued document URL."""
    req = urllib.request.Request(ctx.endpoint_url(presigned), method="GET")
    with urllib.request.urlopen(req, timeout=120, context=_ssl_context(ctx.http_verify)) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """For a report whose terms need explicit acceptance, GetTermForReport serves the terms as a
    PDF of their own, and the token issued with them unlocks a different PDF: the report itself.

    Reference: https://docs.aws.amazon.com/artifact/latest/ug/downloading-documents.html
    """
    art = ctx.client("artifact")
    report_id = _explicit_report(ctx, art)

    term = art.get_term_for_report(reportId=report_id)
    token = term["termToken"]
    assert token, f"GetTermForReport issued an empty termToken: {token!r}"
    t_status, _, t_body = _fetch(ctx, term["documentPresignedUrl"])
    assert t_status == 200, f"the term document URL answered {t_status}, expected 200"
    assert t_body.startswith(b"%PDF-"), f"the term document is not a PDF: {t_body[:12]!r}"

    report_url = art.get_report(reportId=report_id, termToken=token)["documentPresignedUrl"]
    r_status, r_type, r_body = _fetch(ctx, report_url)
    assert r_status == 200, f"the report URL answered {r_status}, expected 200"
    assert r_type == "application/pdf", f"the report is served as {r_type!r}"
    assert r_body.startswith(b"%PDF-"), f"the report is not a PDF: {r_body[:12]!r}"

    term_digest = hashlib.sha256(t_body).hexdigest()
    report_digest = hashlib.sha256(r_body).hexdigest()
    assert term_digest != report_digest, (
        f"the accepted terms ({len(t_body)} bytes) and the report ({len(r_body)} bytes) are the "
        "same document; the terms must be served apart from the report"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
