"""start-search-job-eleven-object-key-conditions-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-search-job-eleven-object-key-conditions-rejected"
GROUP = "validation"
SERVICES = ["backupsearch"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An S3 item filter takes at most 10 ObjectKeys conditions: 11 are refused with a
    ValidationException, while 10 are accepted and the job reports the same 10 conditions.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_BKS_S3ItemFilter.html
    """
    bs = ctx.client("backupsearch")
    keys = [{"Value": f"reports/q{n:02d}/", "Operator": "BEGINS_WITH"} for n in range(11)]
    labels = {"sim2real": CHECK}

    over_name = ctx.unique_name("sim2real-bks-key11-")
    try:
        made = bs.start_search_job(
            Name=over_name,
            SearchScope={"BackupResourceTypes": ["S3"]},
            ItemFilters={"S3ItemFilters": [{"ObjectKeys": keys}]},
            Tags=labels,
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        stray = made["SearchJobIdentifier"]
        ctx.on_cleanup(lambda jid=stray: _halt(bs, jid))
        raise AssertionError(f"11 ObjectKeys conditions were accepted: {made!r}")
    rendered = ", ".join(
        f"StringCondition(value={k['Value']}, operator={k['Operator']})" for k in keys
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '[{rendered}]' at "
        "'itemFilters.s3ItemFilters.1.member.objectKeys' failed to satisfy constraint: "
        "Member must have length less than or equal to 10",
    ), f"unexpected refusal for 11 ObjectKeys conditions: {got!r}"

    # The legal neighbour: 10 conditions are accepted and stored as sent.
    at_name = ctx.unique_name("sim2real-bks-key10-")
    started = bs.start_search_job(
        Name=at_name,
        SearchScope={"BackupResourceTypes": ["S3"]},
        ItemFilters={"S3ItemFilters": [{"ObjectKeys": keys[:10]}]},
        Tags=labels,
    )
    job_id = started["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=job_id: _halt(bs, jid))
    stored = bs.get_search_job(SearchJobIdentifier=job_id)["ItemFilters"]["S3ItemFilters"]
    assert len(stored) == 1, f"expected one S3 item filter on the job, got {stored!r}"
    assert stored[0]["ObjectKeys"] == keys[:10], (
        f"the job's ObjectKeys conditions differ from the 10 sent: {stored[0]['ObjectKeys']!r}"
    )

    names = _names_once_listed(bs, at_name)
    assert over_name not in names, f"the refused request still created a job named {over_name!r}"


def _names_once_listed(bs, name: str) -> set:
    """Poll ListSearchJobs until ``name`` is listed; return every listed Name."""
    deadline = time.monotonic() + 60
    while True:
        names = set()
        for page in bs.get_paginator("list_search_jobs").paginate():
            names.update(j.get("Name") for j in page["SearchJobs"])
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted job {name!r} never appeared in ListSearchJobs")
        time.sleep(2)


def _halt(bs, job_id: str) -> None:
    """Stop the job unless it already reached a terminal status."""
    deadline = time.monotonic() + 60
    while True:
        status = bs.get_search_job(SearchJobIdentifier=job_id)["Status"]
        if status in ("COMPLETED", "FAILED", "STOPPED"):
            return
        if status == "RUNNING":
            try:
                bs.stop_search_job(SearchJobIdentifier=job_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"search job still {status} after stopping it")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
