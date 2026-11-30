"""start-search-job-fifty-one-recovery-point-arns-rejected."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-search-job-fifty-one-recovery-point-arns-rejected"
GROUP = "validation"
SERVICES = ["backupsearch"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SearchScope.BackupResourceArns holds at most 50 recovery points: 51 are refused with a
    ValidationException and mint no job, while exactly 50 are accepted and echoed back.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_BKS_SearchScope.html
    """
    bs = ctx.client("backupsearch")
    prefix = f"arn:aws:backup:{ctx.region}:{ctx.account}:recovery-point:"
    arns = [prefix + str(uuid.UUID(int=n + 1)) for n in range(51)]
    labels = {"sim2real": CHECK}

    over_name = ctx.unique_name("sim2real-bks-rp51-")
    got = _refusal(lambda: bs.start_search_job(
        Name=over_name,
        SearchScope={"BackupResourceTypes": ["S3"], "BackupResourceArns": arns},
        Tags=labels,
    ), ctx, bs)
    listed = ", ".join(arns)
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '[" + listed + "]' at "
        "'searchScope.backupResourceArns' failed to satisfy constraint: "
        "Member must have length less than or equal to 50",
    ), f"unexpected refusal for 51 recovery point ARNs: {got[0]!r} {got[1][-160:]!r}"

    # The legal neighbour: exactly 50 is accepted, and the job keeps all 50.
    at_name = ctx.unique_name("sim2real-bks-rp50-")
    started = bs.start_search_job(
        Name=at_name,
        SearchScope={"BackupResourceTypes": ["S3"], "BackupResourceArns": arns[:50]},
        Tags=labels,
    )
    job_id = started["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=job_id: _halt(bs, jid))
    job = bs.get_search_job(SearchJobIdentifier=job_id)
    kept = job["SearchScope"].get("BackupResourceArns")
    assert sorted(kept or []) == sorted(arns[:50]), (
        f"the accepted job kept {len(kept or [])} recovery point ARNs, expected the 50 sent"
    )
    assert job["Name"] == at_name, f"the accepted job is named {job['Name']!r}"

    # The refused request minted nothing under its Name.
    names = _names_once_listed(bs, at_name)
    assert over_name not in names, f"the refused request still created a job named {over_name!r}"


def _refusal(call, ctx, bs):
    """Return (code, message) of the ClientError ``call`` raises; an accepted call fails."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    job_id = made["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=job_id: _halt(bs, jid))
    raise AssertionError(f"the over-limit request was accepted: {made!r}")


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
