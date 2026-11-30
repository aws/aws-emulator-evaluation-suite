"""export-job-client-token-reuse-with-other-destination-rejected."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-job-client-token-reuse-with-other-destination-rejected"
GROUP = "idempotency"
SERVICES = ["backupsearch"]

_TOKEN_MISMATCH = (
    "At least one of the input parameters is different from the previous call to the "
    "operation. This is not allowed when clientToken is provided in the input."
)


def _refusal(call):
    """(code, message, http status) of the ClientError ``call`` raises; success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _own_bucket(ctx, s3, name: str) -> None:
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _stopped_search_job(ctx, bs) -> str:
    """A search job of this check stopped by the call right after its start, so it can be exported."""
    for _ in range(3):
        job_id = bs.start_search_job(
            Name=ctx.unique_name("sim2real-behav-bks-token-"),
            SearchScope={"BackupResourceTypes": ["S3"]},
            Tags={"sim2real": CHECK},
        )["SearchJobIdentifier"]
        try:
            bs.stop_search_job(SearchJobIdentifier=job_id)
        except ClientError as exc:
            # A job whose empty scope already ended it as FAILED cannot be stopped; start another.
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
            continue
        status = _settle(lambda: bs.get_search_job(SearchJobIdentifier=job_id)["Status"],
                         ("STOPPED", "COMPLETED", "FAILED"), 90.0)
        if status == "STOPPED":
            return job_id
    raise AssertionError("no search job reached STOPPED after three start-and-stop attempts")


def _settle(read, terminal, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in terminal:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {budget_s}s; expected one of {terminal!r}")
        time.sleep(2)


def _await_exports(bs, job_id: str) -> None:
    """Hold bucket removal until every export of the job has finished writing."""
    deadline = time.monotonic() + 45.0
    while True:
        jobs = []
        for page in bs.get_paginator("list_search_result_export_jobs").paginate(
            SearchJobIdentifier=job_id
        ):
            jobs.extend(page["ExportJobs"])
        if all(j["Status"] != "RUNNING" for j in jobs):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"export jobs still RUNNING after 45s: {jobs!r}")
        time.sleep(2)


def _export_ids(bs, job_id: str) -> set:
    ids = set()
    for page in bs.get_paginator("list_search_result_export_jobs").paginate(
        SearchJobIdentifier=job_id
    ):
        ids.update(j["ExportJobIdentifier"] for j in page["ExportJobs"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ClientToken replayed with the same export request returns the same export job, and the
    token reused with a different destination prefix is refused with ConflictException and starts
    nothing; the same request under a fresh token starts a second export job.
    """
    bs = ctx.client("backupsearch")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-bks-token-").lower()
    _own_bucket(ctx, s3, bucket)

    job_id = _stopped_search_job(ctx, bs)
    ctx.on_cleanup(lambda jid=job_id: _await_exports(bs, jid))

    token = str(uuid.uuid4())
    first_spec = {"s3ExportSpecification": {"DestinationBucket": bucket, "DestinationPrefix": "first/"}}
    other_spec = {"s3ExportSpecification": {"DestinationBucket": bucket, "DestinationPrefix": "other/"}}

    first = bs.start_search_result_export_job(
        SearchJobIdentifier=job_id, ExportSpecification=first_spec, ClientToken=token
    )["ExportJobIdentifier"]
    replay = bs.start_search_result_export_job(
        SearchJobIdentifier=job_id, ExportSpecification=first_spec, ClientToken=token
    )["ExportJobIdentifier"]
    assert replay == first, (
        "replaying the identical request under its ClientToken returned a new export job "
        "instead of the first one"
    )

    got = _refusal(lambda: bs.start_search_result_export_job(
        SearchJobIdentifier=job_id, ExportSpecification=other_spec, ClientToken=token
    ))
    assert got == ("ConflictException", _TOKEN_MISMATCH, 409), (
        f"expected ConflictException 409 with {_TOKEN_MISMATCH!r}, got {got!r}"
    )

    listed = _export_ids(bs, job_id)
    assert listed == {first}, (
        f"expected exactly the first export job under the search job after the replay and the "
        f"refusal, got {len(listed)} job(s), first job present: {first in listed}"
    )

    second = bs.start_search_result_export_job(
        SearchJobIdentifier=job_id, ExportSpecification=other_spec, ClientToken=str(uuid.uuid4())
    )["ExportJobIdentifier"]
    assert second != first, "a fresh ClientToken returned the first export job instead of a new one"

    detail = bs.get_search_result_export_job(ExportJobIdentifier=second)
    assert detail["ExportSpecification"] == other_spec, (
        f"expected the second export job to carry {other_spec!r}, got {detail['ExportSpecification']!r}"
    )
    listed = _export_ids(bs, job_id)
    assert listed == {first, second}, (
        f"expected the two export jobs under the search job, got {len(listed)} job(s); "
        f"first present: {first in listed}, second present: {second in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
