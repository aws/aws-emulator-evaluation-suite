"""list-search-job-backups-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-search-job-backups-unissued-next-token-rejected"
GROUP = "error-semantics"
SERVICES = ["backupsearch"]

_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListSearchJobBackups refuses a NextToken it never issued with ValidationException, while
    the same listing of the same search job without a token succeeds before and after."""
    bs = ctx.client("backupsearch")
    started = bs.start_search_job(
        Name=ctx.unique_name("bsjb-token-"),
        SearchScope={"BackupResourceTypes": ["S3"]},
    )
    job_id = started["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=job_id: _stop_unless_done(bs, jid))

    job = _wait_terminal(bs, job_id, ctx)
    assert job["Status"] in _TERMINAL, f"search job never settled: {job!r}"

    control = bs.list_search_job_backups(SearchJobIdentifier=job_id, MaxResults=1)
    assert isinstance(control.get("Results"), list), f"the listing carried no Results: {control!r}"

    forged = base64.b64encode(json.dumps({"offset": 1, "job": job_id}).encode()).decode()
    got = _refusal(
        lambda: bs.list_search_job_backups(
            SearchJobIdentifier=job_id, MaxResults=1, NextToken=forged
        )
    )
    assert got == ("ValidationException", "Malformed Next Token. Please provide a valid Next Token"), (
        f"an unissued NextToken drew {got!r}"
    )

    again = bs.list_search_job_backups(SearchJobIdentifier=job_id, MaxResults=1)
    assert _page(again) == _page(control), (
        f"the tokenless listing changed after the refused call: {_page(control)!r} -> {_page(again)!r}"
    )
    after = bs.get_search_job(SearchJobIdentifier=job_id)
    assert after["Status"] == job["Status"], (
        f"the refused listing moved the job from {job['Status']!r} to {after['Status']!r}"
    )


def _page(resp):
    """The listed backups and the next-page token, without per-request metadata."""
    return resp.get("Results"), resp.get("NextToken")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_terminal(bs, job_id, ctx):
    timeout_s = _budget_s(ctx, 300.0, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        job = bs.get_search_job(SearchJobIdentifier=job_id)
        if job["Status"] not in _TERMINAL and time.monotonic() > deadline and timeout_s < 300.0:
            raise TimeoutError("search job never settled: the run budget ended first; not graded")
        if job["Status"] in _TERMINAL or time.monotonic() > deadline:
            return job
        time.sleep(2)


def _stop_unless_done(bs, job_id):
    try:
        bs.stop_search_job(SearchJobIdentifier=job_id)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code == "ConflictException":
            if bs.get_search_job(SearchJobIdentifier=job_id)["Status"] in _TERMINAL:
                return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
