"""get-report-term-token-of-same-term-sibling-rejected."""
from __future__ import annotations

import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-report-term-token-of-same-term-sibling-rejected"
GROUP = "overly-permissive"
SERVICES = ["artifact"]

_MAX_TERM_READS = 12


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _explicit_reports(ctx, art, limit: int) -> list[str]:
    """Ids of up to ``limit`` published reports whose terms must be accepted explicitly."""
    ids: list[str] = []
    kwargs: dict = {"maxResults": 50}
    while len(ids) < limit:
        page = art.list_reports(**kwargs)
        ids += [
            r["id"] for r in page.get("reports", [])
            if r.get("state") == "PUBLISHED" and r.get("acceptanceType") == "EXPLICIT"
        ]
        nxt = page.get("nextToken")
        left = ctx.time_left()
        if not nxt or (left is not None and left < 60.0):
            break
        kwargs["nextToken"] = nxt
    return ids[:limit]


def _term_path(url: str) -> str:
    """The term document an issued URL names, without its signature."""
    return urllib.parse.urlsplit(url).path


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A termToken unlocks only the report it was issued for: another report that shares the very
    same term document refuses it with ValidationException, while its own token downloads it.

    Reference: https://docs.aws.amazon.com/artifact/latest/APIReference/API_GetReport.html
    """
    art = ctx.client("artifact")
    candidates = _explicit_reports(ctx, art, _MAX_TERM_READS)
    assert len(candidates) >= 2, f"found {len(candidates)} PUBLISHED EXPLICIT reports, need two"

    by_term: dict[str, tuple[str, str]] = {}
    pair = None
    for report_id in candidates:
        term = art.get_term_for_report(reportId=report_id)
        path = _term_path(term["documentPresignedUrl"])
        if path in by_term:
            pair = (by_term[path], (report_id, term["termToken"]))
            break
        by_term[path] = (report_id, term["termToken"])
    assert pair is not None, (
        f"none of {len(candidates)} EXPLICIT reports shares a term document with another"
    )
    (issuer_id, issuer_token), (sibling_id, sibling_token) = pair

    own = art.get_report(reportId=sibling_id, termToken=sibling_token)
    assert own.get("documentPresignedUrl"), f"the sibling's own token gave no document URL: {own!r}"
    issuer_own = art.get_report(reportId=issuer_id, termToken=issuer_token)
    assert issuer_own.get("documentPresignedUrl"), (
        f"the issuing report's own token gave no document URL: {issuer_own!r}"
    )

    code, message = _refusal(lambda: art.get_report(reportId=sibling_id, termToken=issuer_token))
    assert (code, message) == ("ValidationException", "The provided token is invalid."), (
        f"a token issued for another report under the same term was answered {(code, message)!r}"
    )

    again = art.get_report(reportId=sibling_id, termToken=sibling_token)
    assert again.get("documentPresignedUrl"), (
        f"after the refusal the sibling's own token no longer works: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
