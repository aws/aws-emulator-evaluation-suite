"""get-reference-range-longer-than-limit-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-reference-range-longer-than-limit-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_CONTIGS = (("ctgOne", "ACGTTGCA" * 9), ("ctgTwo", "TTAGGCAT" * 5))
_KEY = "contigs.fa"
_DONE_JOB = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")
# store, import-job and reference ids: the model's ^[0-9]+$ pattern, 10 to 36 long
_ID = re.compile(r"[0-9]{10,36}")


def _fasta() -> bytes:
    return "".join(f">{name}\n{seq}\n" for name, seq in _CONTIGS).encode()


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
    bucket = ctx.unique_name("sim2real-omrng-").lower()[:63]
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
    role = ctx.unique_name("sim2real-omrng-")[:64]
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
        name=ctx.unique_name("sim2real-omrng-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_reference_store(id=store_id),
                             "ResourceNotFoundException"))
    assert isinstance(store_id, str) and _ID.fullmatch(store_id), f"store id {store_id!r} off the model pattern"
    job_id = omics.start_reference_import_job(
        referenceStoreId=store_id, roleArn=role_arn,
        sources=[{"sourceFile": f"s3://{bucket}/{_KEY}", "name": ctx.unique_name("sim2real-omrng-"),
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
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetReference accepts a Range of exactly 127 characters, its documented maximum, and serves
    the reference; a 128-character Range is refused with ValidationException naming the bound.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_GetReference.html
    """
    omics = ctx.client("omics")
    bucket = _staged_fasta(ctx)
    store_id, ref_id, meta = _active_reference(ctx, omics, bucket, _reader_role(ctx, bucket))
    size = meta["files"]["source"]["contentLength"]
    assert size == len(_fasta()), f"source contentLength {size!r}, expected {len(_fasta())}"

    def ranged(span: str):
        return omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, range=span)

    at_limit = "0-" + "9" * 125
    past_limit = at_limit + "9"
    assert (len(at_limit), len(past_limit)) == (127, 128), f"spans of {len(at_limit)} and {len(past_limit)}"

    # the legal neighbour: the longest Range the member admits is served
    served = ranged(at_limit)
    data = served["payload"].read()
    assert served["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a 127-character Range answered HTTP {served['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert data == _fasta(), f"a 127-character Range served {data!r}, expected {_fasta()!r}"

    want = ("ValidationException",
            "1 validation error detected: Value at 'range' failed to satisfy constraint: "
            "Member must have length less than or equal to 127", 400)
    got = _refused(lambda: ranged(past_limit))
    assert got == want, f"a 128-character Range answered {got!r}, expected {want!r}"

    after = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)
    assert (after["status"], after["md5"]) == ("ACTIVE", meta["md5"]), (
        f"after the refusal the reference reads {after['status']!r} md5 {after['md5']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
