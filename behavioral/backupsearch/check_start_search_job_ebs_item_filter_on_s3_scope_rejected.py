"""start-search-job-ebs-item-filter-on-s3-scope-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-search-job-ebs-item-filter-on-s3-scope-rejected"
GROUP = "validation"
SERVICES = ["backupsearch"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Item filters must match the scope's resource type: EBS file-path filters on an S3 scope are
    refused, while the same pattern as an S3 object-key filter on that scope is accepted.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_BKS_ItemFilters.html
    """
    bs = ctx.client("backupsearch")
    pattern = [{"Value": "invoices/", "Operator": "BEGINS_WITH"}]
    labels = {"sim2real": CHECK}

    wrong_name = ctx.unique_name("sim2real-bks-ebsf-")
    try:
        made = bs.start_search_job(
            Name=wrong_name,
            SearchScope={"BackupResourceTypes": ["S3"]},
            ItemFilters={"EBSItemFilters": [{"FilePaths": pattern}]},
            Tags=labels,
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        stray = made["SearchJobIdentifier"]
        ctx.on_cleanup(lambda jid=stray: _halt(bs, jid))
        raise AssertionError(f"EBS item filters on an S3 scope were accepted: {made!r}")
    assert got == (
        "ValidationException",
        "Invalid ItemFilters. S3 resource type specified but no S3ItemFilters provided",
    ), (
        f"unexpected refusal for EBS item filters on an S3 scope: {got!r}"
    )

    right_name = ctx.unique_name("sim2real-bks-s3f-")
    started = bs.start_search_job(
        Name=right_name,
        SearchScope={"BackupResourceTypes": ["S3"]},
        ItemFilters={"S3ItemFilters": [{"ObjectKeys": pattern}]},
        Tags=labels,
    )
    job_id = started["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=job_id: _halt(bs, jid))
    filters = bs.get_search_job(SearchJobIdentifier=job_id)["ItemFilters"]
    assert filters.get("S3ItemFilters") == [{"ObjectKeys": pattern}], (
        f"the accepted job's item filters differ from those sent: {filters!r}"
    )
    assert not filters.get("EBSItemFilters"), f"the S3 job carries EBS filters: {filters!r}"

    names = _names_once_listed(bs, right_name)
    assert wrong_name not in names, f"the refused request still created a job named {wrong_name!r}"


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
