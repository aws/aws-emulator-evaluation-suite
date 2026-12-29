"""search-job-encryption-key-reference-kept-in-given-form."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-job-encryption-key-reference-kept-in-given-form"
GROUP = "kms-integration"
SERVICES = ["backupsearch"]

_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")
_EMPTY_SCOPE = "Search scope is empty. Revise search scope input and retry search job"


def _cap(ctx, want_s: float, margin_s: float) -> float:
    """A poll deadline of ``want_s``, cut to the run's remaining time less ``margin_s``."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - margin_s))


def _settle(bs, job_id: str, deadline_s: float) -> dict:
    """Read the search job until it reports a terminal status."""
    end = time.monotonic() + deadline_s
    while True:
        job = bs.get_search_job(SearchJobIdentifier=job_id)
        if job["Status"] in _TERMINAL:
            return job
        if time.monotonic() > end:
            raise AssertionError(f"search job never reached a terminal status: {job['Status']!r}")
        time.sleep(2)


def _start_once_key_visible(start):
    """Start the job, retrying while a just-created key or alias is not yet visible to KMS."""
    for attempt in range(6):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _end_job(bs, job_id: str) -> None:
    """Stop a still-running search job and wait for it to settle; a settled one is left alone."""
    status = bs.get_search_job(SearchJobIdentifier=job_id)["Status"]
    if status == "RUNNING":
        try:
            bs.stop_search_job(SearchJobIdentifier=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    _settle(bs, job_id, 120)


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_alias(kms, alias: str) -> None:
    try:
        kms.delete_alias(AliasName=alias)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A search job keeps the customer key reference exactly as it was given (key ARN, key id,
    alias name or alias ARN) and still reports it once the job has settled."""
    bs = ctx.client("backupsearch")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real search result encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    alias = "alias/" + ctx.unique_name("sim2real-bks-results-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(lambda a=alias: _drop_alias(kms, a))

    forms = {
        "key ARN": key["Arn"],
        "key id": key_id,
        "alias name": alias,
        "alias ARN": f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}",
    }
    # A recovery point no backup holds leaves the scope empty, so each job settles on its own.
    unbacked = f"arn:aws:backup:{ctx.region}:{ctx.account}:recovery-point:{uuid.uuid4()}"
    jobs = {}
    for label, reference in forms.items():
        started = _start_once_key_visible(
            lambda r=reference: bs.start_search_job(
                Name=ctx.unique_name("sim2real-bks-keyform-"),
                SearchScope={"BackupResourceTypes": ["S3"], "BackupResourceArns": [unbacked]},
                EncryptionKeyArn=r,
                Tags={"sim2real": CHECK},
            )
        )
        job_id = started["SearchJobIdentifier"]
        ctx.on_cleanup(lambda j=job_id: _end_job(bs, j))
        jobs[label] = job_id
        read = bs.get_search_job(SearchJobIdentifier=job_id)
        assert read["EncryptionKeyArn"] == reference, (
            f"a job started with the {label} reports EncryptionKeyArn {read['EncryptionKeyArn']!r}, "
            f"not the {reference!r} it was given"
        )

    for label, job_id in jobs.items():
        final = _settle(bs, job_id, _cap(ctx, 180, 90))
        assert final["Status"] == "FAILED" and final.get("StatusMessage") == _EMPTY_SCOPE, (
            f"the job started with the {label} ended {final['Status']!r}: "
            f"{final.get('StatusMessage')!r}"
        )
        assert final["EncryptionKeyArn"] == forms[label], (
            f"after it settled, the job started with the {label} reports EncryptionKeyArn "
            f"{final['EncryptionKeyArn']!r}, not {forms[label]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
