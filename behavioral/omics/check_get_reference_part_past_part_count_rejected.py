"""get-reference-part-past-part-count-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-reference-part-past-part-count-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_CONTIGS = (("ctgOne", "ACGTTGCA" * 9), ("ctgTwo", "TTAGGCAT" * 5))
_KEY = "contigs.fa"
_DONE_JOB = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")
# store, import-job and reference ids: the model's ^[0-9]+$ pattern, 10 to 36 long
_ID = re.compile(r"[0-9]{10,36}")


def _fasta() -> bytes:
    return "".join(f">{name}\n{seq}\n" for name, seq in _CONTIGS).encode()


def _faidx() -> bytes:
    """The samtools faidx rows for the one-line-per-contig FASTA above."""
    rows, offset = [], 0
    for name, seq in _CONTIGS:
        offset += len(name) + 2
        rows.append(f"{name}\t{len(seq)}\t{offset}\t{len(seq)}\t{len(seq) + 1}\n")
        offset += len(seq) + 1
    return "".join(rows).encode()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """(code, message, HTTP status) of the refusal; an unexpected success raises."""
    try:
        resp = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the read was expected to be refused but returned {resp!r}")


def _poll(ctx, read, finished, label: str, cap_s: float):
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 90))
    stop = time.monotonic() + cap
    while True:
        last = read()
        if finished(last):
            return last
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} still unfinished after {cap:.0f}s; last answer {last!r}")
        time.sleep(2)


def _reference_gone(omics, store_id: str, ref_id: str) -> bool:
    try:
        status = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return status == "DELETED"


def _remove_reference(ctx, omics, store_id: str, ref_id: str) -> None:
    _teardown(lambda: omics.delete_reference(referenceStoreId=store_id, id=ref_id),
              "ResourceNotFoundException")()
    _poll(ctx, lambda: _reference_gone(omics, store_id, ref_id), bool, "reference deletion", 120)


def _staged_fasta(ctx) -> str:
    """A private bucket of the check's own holding the FASTA; returns its S3 URI."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ompart-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_fasta())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchBucket"))
    return bucket


def _reader_role(ctx, bucket: str) -> str:
    """A role HealthOmics assumes to read only the staged object's bucket."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-ompart-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # an IAM role ARN carries no Region: arn:<partition>:iam::<account>:role/<name>
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"the role ARN {arn!r} does not name this account and the role created"
    )
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"},
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="fasta-read", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="fasta-read"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role is assumable by the service
    time.sleep(12)
    return arn


def _active_reference(ctx, omics, bucket: str, role_arn: str) -> tuple:
    store_id = omics.create_reference_store(
        name=ctx.unique_name("sim2real-ompart-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_reference_store(id=store_id),
                             "ResourceNotFoundException"))
    assert isinstance(store_id, str) and _ID.fullmatch(store_id), f"store id {store_id!r} off the model pattern"
    job_id = omics.start_reference_import_job(
        referenceStoreId=store_id, roleArn=role_arn,
        sources=[{"sourceFile": f"s3://{bucket}/{_KEY}", "name": ctx.unique_name("sim2real-ompart-"),
                  "tags": {"sim2real": CHECK}}],
    )["id"]
    assert isinstance(job_id, str) and _ID.fullmatch(job_id), f"import job id {job_id!r} off the model pattern"
    job = _poll(ctx, lambda: omics.get_reference_import_job(referenceStoreId=store_id, id=job_id),
                lambda j: j["status"] in _DONE_JOB, "reference import", 1200)
    ref_id = job["sources"][0].get("referenceId")
    if ref_id:
        ctx.on_cleanup(lambda: _remove_reference(ctx, omics, store_id, ref_id))
    assert job["status"] == "COMPLETED", f"the import finished {job['status']!r}: {job['sources']!r}"
    assert isinstance(ref_id, str) and _ID.fullmatch(ref_id), f"reference id {ref_id!r} off the model pattern"
    meta = _poll(ctx, lambda: omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id),
                 lambda m: m["status"] != "IMPORTING", "reference activation", 300)
    assert meta["status"] == "ACTIVE", f"the imported reference is {meta['status']!r}, not 'ACTIVE'"
    return store_id, ref_id, meta


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetReference refuses a part number past the reference's part count, for its source and its
    index, while part 1 of each serves the imported FASTA and its faidx rows unchanged.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_GetReference.html
    """
    omics = ctx.client("omics")
    bucket = _staged_fasta(ctx)
    store_id, ref_id, meta = _active_reference(ctx, omics, bucket, _reader_role(ctx, bucket))

    parts = {kind: meta["files"][kind]["totalParts"] for kind in ("source", "index")}
    assert parts == {"source": 1, "index": 1}, f"part counts {parts!r}, expected one part per file"

    def read(**kw) -> bytes:
        return omics.get_reference(referenceStoreId=store_id, id=ref_id, **kw)["payload"].read()

    # the legal neighbours: the one existing part of each file
    source = read(partNumber=1)
    assert source == _fasta(), f"source part 1 is {source!r}, expected the imported {_fasta()!r}"
    index = read(partNumber=1, file="INDEX")
    assert index == _faidx(), f"index part 1 is {index!r}, expected {_faidx()!r}"

    beyond = parts["source"] + 1
    # AWS answers a part that does not exist with its error code as the message
    want = ("ResourceNotFoundException", "ResourceNotFoundException", 404)
    got = _refused(lambda: read(partNumber=beyond))
    assert got == want, f"source part {beyond} answered {got!r}, expected {want!r}"
    got = _refused(lambda: read(partNumber=beyond, file="INDEX"))
    assert got == want, f"index part {beyond} answered {got!r}, expected {want!r}"

    # the refusals changed nothing: the reference is still ACTIVE with the same bytes
    after = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)
    assert (after["status"], after["md5"]) == ("ACTIVE", meta["md5"]), (
        f"after the refusals the reference reads {after['status']!r} md5 {after['md5']!r}"
    )
    again = read(partNumber=1)
    assert again == source, f"source part 1 now reads {again!r}, expected {source!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
