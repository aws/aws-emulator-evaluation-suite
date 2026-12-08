"""start-test-unowned-servers-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-test-unowned-servers-rejected"
GROUP = "launch-jobs"
SERVICES = ["mgn"]


def _refusal_of(ctx, mgn, call):
    """The ClientError ``call`` raises; an accepted call has its job deleted and raises."""
    try:
        response = call()
    except ClientError as exc:
        return exc
    job_id = (response.get("job") or {}).get("jobID")
    if job_id:
        ctx.on_cleanup(lambda: mgn.delete_job(jobID=job_id))
    raise AssertionError(f"StartTest was accepted: {response!r}")


def _all_job_ids(mgn) -> set:
    """Every job id DescribeJobs lists, read with no filter so no job field narrows it."""
    ids, token = set(), None
    while True:
        params = {"nextToken": token} if token else {}
        page = mgn.describe_jobs(**params)
        ids |= {j.get("jobID") for j in page.get("items", [])}
        token = page.get("nextToken")
        if not token:
            return ids


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:mgn-initialized",
)
def run(ctx) -> None:
    """StartTest over source server ids the account does not hold is refused as a conflict that
    lists a not-found entry per id, and the account's unfiltered job listing is unchanged.
    """
    mgn = ctx.client("mgn")
    run_tag = ctx.unique_name("sim2real-stt-")
    ids = sorted(
        "s-" + hashlib.sha256(f"{run_tag}/{n}".encode()).hexdigest()[:17] for n in (1, 2)
    )
    jobs_before = _all_job_ids(mgn)

    exc = _refusal_of(
        ctx, mgn, lambda: mgn.start_test(sourceServerIDs=ids, tags={"sim2real": run_tag})
    )
    top = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert top == (
        "ConflictException",
        "Could not launch any test instance - some or all of the specified source servers do "
        "not exist, or have the wrong lifecycle state, or other issue encountered.",
    ), f"StartTest over ids the account does not hold answered {top!r}"
    assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 409, (
        f"HTTP status {exc.response['ResponseMetadata']['HTTPStatusCode']!r}, expected 409"
    )

    entries = sorted(
        (e.get("resourceId"), e.get("code"), e.get("resourceType"), e.get("message"))
        for e in exc.response.get("errors") or []
    )
    expected = [
        (
            sid,
            "ResourceNotFoundException",
            "Source server",
            f"Source server with Id: '{sid}' was not found",
        )
        for sid in ids
    ]
    assert entries == expected, f"per-server errors were {entries!r}, expected one per id"

    added = _all_job_ids(mgn) - jobs_before
    assert added == set(), f"the refused StartTest added {len(added)} job(s) to the listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
