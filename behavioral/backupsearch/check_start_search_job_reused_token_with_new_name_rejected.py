"""start-search-job-reused-token-with-new-name-rejected."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-search-job-reused-token-with-new-name-rejected"
GROUP = "idempotency"
SERVICES = ["backupsearch"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ClientToken replayed with a different Name is refused with ConflictException and mints no
    job under that Name, while the original request replayed verbatim still returns the first job.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_BKS_StartSearchJob.html
    """
    bs = ctx.client("backupsearch")
    token = str(uuid.uuid4())
    scope = {"BackupResourceTypes": ["S3"]}
    labels = {"sim2real": CHECK}
    first_name = ctx.unique_name("sim2real-bks-tok-a-")
    other_name = ctx.unique_name("sim2real-bks-tok-b-")

    original = bs.start_search_job(
        ClientToken=token, Name=first_name, SearchScope=scope, Tags=labels
    )
    first_id = original["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=first_id: _halt(bs, jid))

    try:
        stray = bs.start_search_job(
            ClientToken=token, Name=other_name, SearchScope=scope, Tags=labels
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        stray_id = stray["SearchJobIdentifier"]
        ctx.on_cleanup(lambda jid=stray_id: _halt(bs, jid))
        raise AssertionError(f"a reused ClientToken with a new Name was accepted: {stray!r}")
    assert got == (
        "ConflictException",
        "At least one of the input parameters is different from the previous call to the "
        "operation. This is not allowed when clientToken is provided in the input.",
    ), f"unexpected refusal for a reused token with a new Name: {got!r}"
    assert status == 409, f"expected HTTP 409 for the conflict, got {status!r}"

    # The refused call created nothing: no job carries the second Name.
    names = _listed_with(bs, first_name)
    assert other_name not in names, f"the refused call still created a job named {other_name!r}"

    # Replaying the original request verbatim is still idempotent.
    again = bs.start_search_job(ClientToken=token, Name=first_name, SearchScope=scope, Tags=labels)
    assert again["SearchJobIdentifier"] == first_id, (
        f"a verbatim replay returned job {again['SearchJobIdentifier']!r}, expected the first job"
    )
    fetched = bs.get_search_job(SearchJobIdentifier=first_id)
    assert fetched["Name"] == first_name, f"the first job's Name changed to {fetched['Name']!r}"


def _listed_with(bs, name: str) -> set:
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
