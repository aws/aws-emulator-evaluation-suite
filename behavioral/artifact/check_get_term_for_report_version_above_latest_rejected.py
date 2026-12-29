"""get-term-for-report-version-above-latest-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-term-for-report-version-above-latest-rejected"
GROUP = "overly-permissive"
SERVICES = ["artifact"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _passthrough_report(ctx, art) -> dict:
    """The first published PASSTHROUGH report summary in the catalogue."""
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetTermForReport for a version one past the report's latest fails UnauthorizedException
    and issues no token, while the latest version issues a token that GetReport accepts.

    Reference: https://docs.aws.amazon.com/artifact/latest/APIReference/API_GetTermForReport.html
    """
    art = ctx.client("artifact")
    report_id = _passthrough_report(ctx, art)["id"]
    latest = art.get_report_metadata(reportId=report_id)["reportDetails"]["version"]
    assert isinstance(latest, int) and latest >= 1, f"report version read back as {latest!r}"

    issued = art.get_term_for_report(reportId=report_id, reportVersion=latest)
    assert issued.get("termToken"), f"the latest version issued no termToken: {issued!r}"
    got = art.get_report(reportId=report_id, reportVersion=latest, termToken=issued["termToken"])
    assert got.get("documentPresignedUrl"), f"the latest version's token gave no document: {got!r}"

    beyond = latest + 1
    code, message = _refusal(
        lambda: art.get_term_for_report(reportId=report_id, reportVersion=beyond)
    )
    assert (code, message) == ("UnauthorizedException", "Unauthorized"), (
        f"version {beyond} of a report whose latest is {latest} was answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
