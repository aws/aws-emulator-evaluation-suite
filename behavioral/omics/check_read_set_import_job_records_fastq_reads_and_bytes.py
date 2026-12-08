"""read-set-import-job-records-fastq-reads-and-bytes."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-set-import-job-records-fastq-reads-and-bytes"
GROUP = "data-plane"
SERVICES = ["omics"]

_READS = (
    ("frag-a", "ACGTTGCAACGTAGCTAGCA", "IIIIIHHHHHIIIIIHHHHH"),
    ("frag-b", "GGCATTACGATCGATCGGTA", "HHHHHIIIIIHHHHHIIIII"),
    ("frag-c", "TTAGCCGTAAGCTTAGGCAT", "IIHHIIHHIIIIHHIIHHII"),
    ("frag-d", "CCGGTTAAGGCCTTAAGGCA", "HHIIHHIIHHHHIIHHIIHH"),
)
_JOB_DONE = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")
_NUMERIC_ID = re.compile(r"^[0-9]{10,36}$")


def _fastq() -> bytes:
    return "".join(f"@{name}\n{seq}\n+\n{qual}\n" for name, seq, qual in _READS).encode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait bounded by the time left less ``reserve_s``, with a 20 s floor."""
    return max(20.0, min(cap_s, ctx.time_left() - reserve_s))


def _job_finished(ctx, omics, store_id: str, job_id: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 1200.0, 120.0)
    while True:
        job = omics.get_read_set_import_job(sequenceStoreId=store_id, id=job_id)
        if job["status"] in _JOB_DONE:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"import job still {job['status']!r} at its deadline")
        time.sleep(2)


def _read_set_settled(ctx, omics, store_id: str, read_set_id: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 300.0, 90.0)
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] in ("ACTIVE", "FAILED"):
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"read set still {meta['status']!r} at its deadline")
        time.sleep(2)


def _delete_read_set(ctx, omics, store_id: str, read_set_id: str) -> None:
    omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    deadline = time.monotonic() + _wait_s(ctx, 180.0, 30.0)
    while True:
        try:
            status = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"read set still {status!r} after its delete")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A gzipped FASTQ imported from S3 by an import job becomes an ACTIVE read set that counts its reads
    and bases and serves the imported records back, under the subject and sample the job named.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_StartReadSetImportJob.html
    Reference: https://docs.aws.amazon.com/omics/latest/dev/import-sequence-store.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    omics = ctx.client("omics")
    fastq = _fastq()

    bucket = ctx.unique_name("sim2real-omics-rsimp-").lower()
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="input/sample.fastq.gz", Body=gzip.compress(fastq, mtime=0))

    role = ctx.unique_name("sim2real-omics-rsimp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    reads_access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetBucketLocation", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="fastq-source", PolicyDocument=json.dumps(reads_access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="fastq-source"), "NoSuchEntity")
    )

    store_id = omics.create_sequence_store(name=ctx.unique_name("sim2real-omics-rsimp-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id), "ResourceNotFoundException"))

    # fixed-wait: IAM exposes no signal that a new role is assumable by a service principal
    time.sleep(10)
    read_set_name = ctx.unique_name("sim2real-reads-")
    started = omics.start_read_set_import_job(
        sequenceStoreId=store_id,
        roleArn=role_arn,
        clientToken=ctx.unique_name("imp-"),
        sources=[
            {
                "sourceFiles": {"source1": f"s3://{bucket}/input/sample.fastq.gz"},
                "sourceFileType": "FASTQ",
                "subjectId": "subject-imp-7",
                "sampleId": "sample-imp-7",
                "name": read_set_name,
                "tags": {"sim2real": CHECK},
            }
        ],
    )
    job_id = started["id"]
    ctx.on_cleanup(lambda: _job_finished(ctx, omics, store_id, job_id))
    assert _NUMERIC_ID.match(job_id), f"import job id {job_id!r} is not 10-36 digits"
    assert started["sequenceStoreId"] == store_id, f"job names store {started['sequenceStoreId']!r}"
    assert started["roleArn"] == role_arn, "job echoes a different role ARN than the one passed"
    assert started["status"] in ("SUBMITTED", "IN_PROGRESS", "COMPLETED"), f"job started {started['status']!r}"

    job = _job_finished(ctx, omics, store_id, job_id)
    source = job["sources"][0]
    read_set_id = source.get("readSetId")
    if read_set_id:
        ctx.on_cleanup(lambda: _delete_read_set(ctx, omics, store_id, read_set_id))
    assert job["status"] == "COMPLETED", (
        f"import ended {job['status']!r}: {job.get('statusMessage')!r}; source {source.get('status')!r}: "
        f"{source.get('statusMessage')!r}"
    )
    assert _NUMERIC_ID.match(read_set_id or ""), f"completed source carries read set id {read_set_id!r}"
    assert (source["subjectId"], source["sampleId"]) == ("subject-imp-7", "sample-imp-7"), (
        f"job source names subject/sample {source['subjectId']!r}/{source['sampleId']!r}"
    )

    meta = _read_set_settled(ctx, omics, store_id, read_set_id)
    assert meta["status"] == "ACTIVE", f"read set ended {meta['status']!r}: {meta.get('statusMessage')!r}"
    got = (meta["name"], meta["subjectId"], meta["sampleId"], meta["fileType"])
    want = (read_set_name, "subject-imp-7", "sample-imp-7", "FASTQ")
    assert got == want, f"read set name/subject/sample/type {got!r}, expected {want!r}"
    info = meta["sequenceInformation"]
    counts = (info.get("totalReadCount"), info.get("totalBaseCount"))
    want_counts = (len(_READS), sum(len(seq) for _, seq, _ in _READS))
    assert counts == want_counts, f"read/base counts {counts!r}, expected {want_counts!r}"

    served = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, file="SOURCE1", partNumber=1)
    body = gzip.decompress(served["payload"].read())
    assert body == fastq, f"read set serves {body[:120]!r}, expected the {len(fastq)} imported bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
