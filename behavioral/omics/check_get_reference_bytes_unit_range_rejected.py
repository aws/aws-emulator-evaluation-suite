"""get-reference-bytes-unit-range-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-reference-bytes-unit-range-rejected"
GROUP = "overly-permissive"
SERVICES = ["omics"]

_ASSUME_BY_OMICS = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_TERMINAL_JOB = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetReference refuses a Range written with an HTTP `bytes=` unit: the member admits only digits
    and punctuation. The same span without the unit is served, the reference's full bytes.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_GetReference.html
    """
    omics = ctx.client("omics")
    fasta = _genome()
    store_id, ref_id = _imported_reference(ctx, fasta)

    # positive control: the legal neighbour without the unit is accepted
    plain = omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, range="0-19")
    body = plain["payload"].read()
    assert body == fasta, f"range '0-19' returned {len(body)} bytes {body[:24]!r}, expected the {len(fasta)} stored bytes"

    pattern_msg = (
        "1 validation error detected: Value at 'range' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\p{N}||\\p{P}]+"
    )
    for rng in ("bytes=0-19", "bytes=-20"):
        got = _refusal(lambda r=rng: omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, range=r))
        assert got == ("ValidationException", pattern_msg), (
            f"range {rng!r} returned {got!r}, expected ('ValidationException', {pattern_msg!r})"
        )

    # the refusals left the reference readable and unchanged
    again = omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1)["payload"].read()
    assert again == fasta, f"after the refusals part 1 is {len(again)} bytes, expected {len(fasta)}"
    status = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["status"]
    assert status == "ACTIVE", f"reference status after the refusals is {status!r}, expected 'ACTIVE'"


def _genome() -> bytes:
    """One contig of 180 bases wrapped at 60 columns, from a fixed recurrence."""
    alphabet = "CTAG"
    bases = "".join(alphabet[(5 * k + k // 4) % 4] for k in range(180))
    return (">unitTest\n" + "\n".join(bases[i:i + 60] for i in range(0, 180, 60)) + "\n").encode()


def _refusal(call) -> tuple[str, str]:
    """The (code, message) of the ClientError ``call`` raises; success is a failure of the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _gone_or_raise(undo, *not_found: str):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return wrapped


def _until_reference_gone(ctx, omics, store_id: str, ref_id: str) -> None:
    deadline = time.monotonic() + max(10.0, min(120.0, ctx.time_left() - 30))
    last = None
    while True:
        try:
            last = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"reference still readable after delete, status {last!r}")
        time.sleep(2)


def _imported_reference(ctx, fasta: bytes) -> tuple[str, str]:
    """A bucket, a role omics can assume to read it, a reference store and one COMPLETED import."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    omics = ctx.client("omics")

    bucket = ctx.unique_name("sim2real-omics-unit-").lower()
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)

    def _empty_and_delete() -> None:
        listed = s3.list_objects_v2(Bucket=bucket)
        for obj in listed.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_gone_or_raise(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="genome.fa", Body=fasta)

    role = ctx.unique_name("sim2real-omics-unit-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_OMICS),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_or_raise(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_bucket = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-genome", PolicyDocument=json.dumps(read_bucket))
    ctx.on_cleanup(
        _gone_or_raise(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-genome"), "NoSuchEntity")
    )

    store_id = omics.create_reference_store(name=ctx.unique_name("sim2real-refstore-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(
        _gone_or_raise(lambda: omics.delete_reference_store(id=store_id), "ResourceNotFoundException")
    )

    # fixed-wait: IAM exposes no signal that a new role is assumable by a service principal
    time.sleep(10)
    job_id = omics.start_reference_import_job(
        referenceStoreId=store_id,
        roleArn=role_arn,
        sources=[{"sourceFile": f"s3://{bucket}/genome.fa", "name": ctx.unique_name("sim2real-ref-")}],
    )["id"]
    ctx.on_cleanup(lambda: _job_settled(ctx, omics, store_id, job_id))
    job = _job_settled(ctx, omics, store_id, job_id)
    assert job["status"] == "COMPLETED", f"import ended {job['status']!r}: {job.get('statusMessage')!r}"
    ref_id = job["sources"][0]["referenceId"]
    ctx.on_cleanup(lambda: _delete_reference_and_wait(ctx, omics, store_id, ref_id))
    return store_id, ref_id


def _job_settled(ctx, omics, store_id: str, job_id: str) -> dict:
    deadline = time.monotonic() + max(30.0, min(600.0, ctx.time_left() - 60))
    while True:
        job = omics.get_reference_import_job(referenceStoreId=store_id, id=job_id)
        if job["status"] in _TERMINAL_JOB:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"import job still {job['status']!r} at its deadline")
        time.sleep(2)


def _delete_reference_and_wait(ctx, omics, store_id: str, ref_id: str) -> None:
    try:
        omics.delete_reference(referenceStoreId=store_id, id=ref_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_reference_gone(ctx, omics, store_id, ref_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
