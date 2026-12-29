"""report-downloads-carry-distinct-watermarks."""
from __future__ import annotations

import hashlib
import ssl
import urllib.request

from behavioral_harness import tags

CHECK = "report-downloads-carry-distinct-watermarks"
GROUP = "data-plane"
SERVICES = ["artifact"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _first_published_passthrough(ctx, art) -> dict:
    """The first published report that needs no explicit term acceptance, paging the catalogue."""
    kwargs: dict = {"maxResults": 50}
    while True:
        page = art.list_reports(**kwargs)
        for summary in page.get("reports", []):
            if summary.get("state") == "PUBLISHED" and summary.get("acceptanceType") == "PASSTHROUGH":
                return summary
        nxt = page.get("nextToken")
        left = ctx.time_left()
        if not nxt or (left is not None and left < 60.0):
            raise AssertionError("the report catalogue lists no PUBLISHED PASSTHROUGH report")
        kwargs["nextToken"] = nxt


def _pdf_digest(ctx, presigned: str) -> tuple[int, str, int]:
    """(status, sha256 of the whole body, body length) of one GET of a document URL."""
    req = urllib.request.Request(ctx.endpoint_url(presigned), method="GET")
    with urllib.request.urlopen(req, timeout=120, context=_ssl_context(ctx.http_verify)) as resp:
        body = resp.read()
        status = resp.status
    assert body.startswith(b"%PDF-"), f"document body does not start as a PDF: {body[:12]!r}"
    return status, hashlib.sha256(body).hexdigest(), len(body)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Every GetReport call generates its own copy of the report: two downloads of one report
    differ in bytes (each carries its own watermark), while one URL fetched twice serves the same.

    Reference: https://docs.aws.amazon.com/artifact/latest/ug/downloading-documents.html
    """
    art = ctx.client("artifact")
    report_id = _first_published_passthrough(ctx, art)["id"]

    token = art.get_term_for_report(reportId=report_id)["termToken"]
    first_url = art.get_report(reportId=report_id, termToken=token)["documentPresignedUrl"]
    second_url = art.get_report(reportId=report_id, termToken=token)["documentPresignedUrl"]

    status_a, digest_a, size_a = _pdf_digest(ctx, first_url)
    status_a2, digest_a2, _ = _pdf_digest(ctx, first_url)
    status_b, digest_b, size_b = _pdf_digest(ctx, second_url)

    assert (status_a, status_a2, status_b) == (200, 200, 200), (
        f"document fetches answered {(status_a, status_a2, status_b)!r}, expected all 200"
    )
    assert digest_a == digest_a2, (
        f"one issued URL served two different bodies ({size_a} bytes, then another): "
        "a download, once generated, is fixed"
    )
    assert digest_a != digest_b, (
        f"two GetReport calls served byte-identical documents ({size_a} and {size_b} bytes); "
        "each download must carry its own watermark"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
