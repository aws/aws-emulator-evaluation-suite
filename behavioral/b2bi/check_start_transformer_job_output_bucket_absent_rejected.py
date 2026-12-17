"""start-transformer-job-output-bucket-absent-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transformer-job-output-bucket-absent-rejected"
GROUP = "data-plane"
SERVICES = ["b2bi"]

_SOURCE_KEY = "inbound/po-3318.edi"
_PREFIX = "converted/"
# One X12 4010 interchange holding a single 850 purchase order.
_INTERCHANGE = (
    "ISA*00*          *00*          *ZZ*CEDARMILLS     *ZZ*LANTERNGOODS   "
    "*240115*0930*U*00401*000003318*0*T*>~"
    "GS*PO*CEDARMILLS*LANTERNGOODS*20240115*0930*3318*X*004010~"
    "ST*850*0001~"
    "BEG*00*SA*PO-3318-OAK**20240115~"
    "PO1*1*12*EA*4.75**VP*OAK-PEG-40~"
    "CTT*1~"
    "SE*5*0001~"
    "GE*1*3318~"
    "IEA*1*000003318~"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, bucket: str) -> None:
    """Create a tagged bucket the B2BI service may read and write for this account only."""
    # us-east-1 takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statement = {
        "Sid": "B2biJobAccess",
        "Effect": "Allow",
        "Principal": {"Service": "b2bi.amazonaws.com"},
        "Action": ["s3:GetObject", "s3:GetObjectAttributes", "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))


def _refused(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {answer!r}")


def _finished(ctx, b2bi, transformer_id: str, job_id: str) -> dict:
    """Read the job until it reports succeeded or failed; a fresh id may read as not found first."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(240.0, left - 60.0))
    while True:
        try:
            job = b2bi.get_transformer_job(transformerId=transformer_id, transformerJobId=job_id)
            if job["status"] in ("succeeded", "failed"):
                return job
            seen = job["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            seen = "not yet readable"
        if time.monotonic() > deadline:
            raise AssertionError(f"transformer job still {seen!r} at the deadline")
        time.sleep(2)


def _accepted_once_visible(start, refusal) -> dict:
    """Run ``start`` until it is accepted; a newly created bucket can keep drawing ``refusal`` briefly."""
    pause = 2.0
    for attempt in range(10):
        try:
            return start()
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != refusal or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable: the last attempt raises")


def _keys(s3, bucket: str) -> list:
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTransformerJob refuses an output bucket that does not exist and writes nothing; once that
    bucket is created, the identical request runs a job whose converted order lands in it.

    Reference: https://docs.aws.amazon.com/b2bi/latest/APIReference/API_StartTransformerJob.html
    """
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")

    source = ctx.unique_name("sim2real-b2bi-src-").lower()
    _make_bucket(ctx, s3, source)
    s3.put_object(Bucket=source, Key=_SOURCE_KEY, Body=_INTERCHANGE.encode())

    made = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-outb-"),
        inputConversion={
            "fromFormat": "X12",
            "formatOptions": {"x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}},
        },
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    transformer_id = made["transformerId"]
    ctx.on_cleanup(
        _teardown(lambda t=transformer_id: b2bi.delete_transformer(transformerId=t), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"tr-[a-zA-Z0-9_-]+", transformer_id), f"transformer id shape: {transformer_id!r}"
    b2bi.update_transformer(transformerId=transformer_id, status="active")

    # A name this run made up and has not created yet.
    target = ctx.unique_name("sim2real-b2bi-dst-").lower()

    def start():
        return b2bi.start_transformer_job(
            inputFile={"bucketName": source, "key": _SOURCE_KEY},
            outputLocation={"bucketName": target, "key": _PREFIX},
            transformerId=transformer_id,
        )

    got = _refused(start)
    want = ("ValidationException", f"Output Bucket {target} is not in current region {ctx.region}")
    assert got == want, f"start with an absent output bucket: expected {want!r}, got {got!r}"
    assert _keys(s3, source) == [_SOURCE_KEY], f"the refused request wrote to the input bucket: {_keys(s3, source)!r}"

    # Restore the one missing thing: the output bucket now exists.
    _make_bucket(ctx, s3, target)
    started = _accepted_once_visible(start, want)
    job_id = started["transformerJobId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{25}", job_id), f"job id is not 25 id characters: length {len(job_id)}"
    job = _finished(ctx, b2bi, transformer_id, job_id)
    assert job["status"] == "succeeded", f"job ended {job['status']!r}: {job.get('message')!r}"

    reported = job.get("outputFiles", [])
    assert reported, f"the succeeded job reported no output files: {job!r}"
    elsewhere = [f for f in reported if f["bucketName"] != target or not f["key"].startswith(_PREFIX)]
    assert not elsewhere, f"output reported outside {_PREFIX!r} of the output bucket: {elsewhere!r}"
    written = _keys(s3, target)
    missing = [f["key"] for f in reported if f["key"] not in written]
    assert not missing, f"reported output keys absent from the output bucket: {missing!r}; it holds {written!r}"
    body = s3.get_object(Bucket=target, Key=reported[0]["key"])["Body"].read().decode()
    assert "PO-3318-OAK" in body, f"converted output does not carry the order number: {body[:300]!r}"
    assert _keys(s3, source) == [_SOURCE_KEY], f"the job wrote to the input bucket: {_keys(s3, source)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
