"""start-transformer-job-input-key-names-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transformer-job-input-key-names-prefix-rejected"
GROUP = "data-plane"
SERVICES = ["b2bi"]

_FOLDER = "drop/2024-02/"
_DOCUMENT = _FOLDER + "order-5120.x12"
_OUT = "parsed/"
# A single X12 4010 850 purchase order in its interchange and functional group envelopes.
_ORDER = "~".join(
    [
        "ISA*00*          *00*          *ZZ*BRIGHTFIELD    *ZZ*OSPREYTRADING  "
        "*240203*1415*U*00401*000005120*0*T*>",
        "GS*PO*BRIGHTFIELD*OSPREYTRADING*20240203*1415*5120*X*004010",
        "ST*850*0001",
        "BEG*00*SA*PO-5120-TEAL**20240203",
        "PO1*1*3*CS*18.00**VP*TEAL-MUG-12",
        "CTT*1",
        "SE*5*0001",
        "GE*1*5120",
        "IEA*1*000005120",
        "",
    ]
)


def _guarded(undo, *gone_codes: str):
    """Wrap a delete so it raises on every error except the given already-gone codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _error_of(call):
    """The ``(code, message)`` ``call`` is refused with; raises if it succeeds."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _under(s3, bucket: str, prefix: str) -> list:
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", []))


def _terminal(ctx, b2bi, transformer_id: str, job_id: str) -> dict:
    """Poll GetTransformerJob to succeeded or failed, tolerating not-found just after the start."""
    remaining = ctx.time_left() or 300.0
    stop = time.monotonic() + max(10.0, min(240.0, remaining - 60.0))
    state = None
    while time.monotonic() <= stop:
        try:
            job = b2bi.get_transformer_job(transformerId=transformer_id, transformerJobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            state = "unreadable"
        else:
            if job["status"] in ("succeeded", "failed"):
                return job
            state = job["status"]
        time.sleep(2)
    raise AssertionError(f"the job never reached a terminal status; last seen {state!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTransformerJob refuses an inputFile key that ends in a slash, naming a folder rather than
    a document, and converts nothing; the same request naming the document inside that folder runs.

    Reference: https://docs.aws.amazon.com/b2bi/latest/APIReference/API_StartTransformerJob.html
    """
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-b2bi-fold-").lower()
    # S3 refuses an explicit us-east-1 LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TransformerReadWrite",
                "Effect": "Allow",
                "Principal": {"Service": "b2bi.amazonaws.com"},
                "Action": ["s3:GetObject", "s3:GetObjectAttributes", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    s3.put_object(Bucket=bucket, Key=_DOCUMENT, Body=_ORDER.encode())

    created = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-fold-"),
        inputConversion={
            "fromFormat": "X12",
            "formatOptions": {"x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}},
        },
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    tid = created["transformerId"]
    assert re.fullmatch(r"tr-[a-zA-Z0-9_-]+", tid), f"transformer id is not tr- and id characters: length {len(tid)}"
    ctx.on_cleanup(_guarded(lambda t=tid: b2bi.delete_transformer(transformerId=t), "ResourceNotFoundException"))
    activated = b2bi.update_transformer(transformerId=tid, status="active")
    assert activated["status"] == "active", f"transformer status after activation: {activated['status']!r}"

    def run_job(key):
        return b2bi.start_transformer_job(
            inputFile={"bucketName": bucket, "key": key},
            outputLocation={"bucketName": bucket, "key": _OUT},
            transformerId=tid,
        )

    got = _error_of(lambda: run_job(_FOLDER))
    want = ("ValidationException", "inputFile key is not a file name")
    assert got == want, f"input key {_FOLDER!r}: expected {want!r}, got {got!r}"
    assert _under(s3, bucket, _OUT) == [], f"the refused request produced output: {_under(s3, bucket, _OUT)!r}"

    # The legal neighbour: the document's own key under that folder.
    job_id = run_job(_DOCUMENT)["transformerJobId"]
    assert isinstance(job_id, str) and re.fullmatch(r"[a-zA-Z0-9_-]{25}", job_id), f"job id is not 25 id characters: {type(job_id).__name__} of length {len(job_id)}"
    job = _terminal(ctx, b2bi, tid, job_id)
    assert job["status"] == "succeeded", f"job on {_DOCUMENT!r} ended {job['status']!r}: {job.get('message')!r}"
    files = [f["key"] for f in job.get("outputFiles", [])]
    assert files, f"the succeeded job reported no output: {job!r}"
    stray = [k for k in files if not k.startswith(_OUT + "order-5120.x12.")]
    assert not stray, f"output keys not named after the input document under {_OUT!r}: {stray!r}"
    stored = _under(s3, bucket, _OUT)
    assert set(files) <= set(stored), f"reported {files!r}, but the bucket holds {stored!r}"
    text = s3.get_object(Bucket=bucket, Key=files[0])["Body"].read().decode()
    assert "PO-5120-TEAL" in text, f"converted output lacks the purchase order number: {text[:300]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
