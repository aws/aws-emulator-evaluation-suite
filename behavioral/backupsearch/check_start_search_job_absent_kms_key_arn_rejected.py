"""start-search-job-absent-kms-key-arn-rejected."""
from __future__ import annotations

import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-search-job-absent-kms-key-arn-rejected"
GROUP = "kms-integration"
SERVICES = ["backupsearch"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _expect_refusal(got: tuple[str, str], want: tuple[str, str]) -> None:
    """Assert a refusal's (code, message) equals the expected pair."""
    assert got == want, f"refused with {got!r}, expected {want!r}"


def _cap(ctx, want_s: float, margin_s: float) -> float:
    """A poll deadline of ``want_s``, cut to the run's remaining time less ``margin_s``."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - margin_s))


def _names_listed(bs, wanted: set[str]) -> set[str]:
    """Which of ``wanted`` appear among the account's search jobs, every page read."""
    seen = set()
    for page in bs.get_paginator("list_search_jobs").paginate(PaginationConfig={"PageSize": 1000}):
        seen.update(j.get("Name") for j in page.get("SearchJobs", []) if j.get("Name") in wanted)
    return seen


def _end_job(bs, job_id: str) -> None:
    """Stop a still-running search job and wait until it settles."""
    end = time.monotonic() + 120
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
        if time.monotonic() > end:
            raise AssertionError(f"search job still {status!r} after it was stopped")
        time.sleep(2)


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartSearchJob refuses a well-formed key ARN in the caller's account that names no key,
    creating no job, while the same request naming the account's own key starts one."""
    bs = ctx.client("backupsearch")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real search result encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))

    absent_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    refused_name = ctx.unique_name("sim2real-bks-nokey-")
    code, message = _refusal(
        lambda: bs.start_search_job(
            Name=refused_name,
            SearchScope={"BackupResourceTypes": ["S3"]},
            EncryptionKeyArn=absent_arn,
            Tags={"sim2real": CHECK},
        )
    )
    # The service relays the key service's answer, which carries that call's own request id and,
    # after it, may carry the count of attempts the service made.
    relayed = re.sub(r" \(SDK Attempt Count: \d+\)$", "", message)
    relayed = re.sub(r"Request ID: [0-9a-f-]{36}\)$", "Request ID: <id>)", relayed)
    _expect_refusal(
        (code, relayed),
        (
            "ResourceNotFoundException",
            f"Key '{absent_arn}' does not exist (Service: Kms, Status Code: 400, Request ID: <id>)",
        ),
    )

    accepted_name = ctx.unique_name("sim2real-bks-ownkey-")
    started = bs.start_search_job(
        Name=accepted_name,
        SearchScope={"BackupResourceTypes": ["S3"]},
        EncryptionKeyArn=key["Arn"],
        Tags={"sim2real": CHECK},
    )
    job_id = started["SearchJobIdentifier"]
    ctx.on_cleanup(lambda j=job_id: _end_job(bs, j))
    read = bs.get_search_job(SearchJobIdentifier=job_id)
    assert read["Name"] == accepted_name and read["EncryptionKeyArn"] == key["Arn"], (
        f"the job started with the account's own key reads back as "
        f"{read.get('Name')!r} / {read.get('EncryptionKeyArn')!r}"
    )

    deadline = time.monotonic() + _cap(ctx, 120, 90)
    while True:
        listed = _names_listed(bs, {accepted_name, refused_name})
        if accepted_name in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {accepted_name}, (
        f"ListSearchJobs shows {sorted(listed)!r} of the two names; expected only the accepted job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
