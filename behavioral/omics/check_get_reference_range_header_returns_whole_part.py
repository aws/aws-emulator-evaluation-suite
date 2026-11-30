"""get-reference-range-header-returns-whole-part."""
from __future__ import annotations

import hashlib
import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-reference-range-header-returns-whole-part"
GROUP = "data-plane"
SERVICES = ["omics"]

_ASSUME_BY_OMICS = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_TERMINAL_JOB = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An imported reference reads back byte-exact with the md5 its metadata reports; GetReference
    ignores a Range value and serves the whole part with no Content-Range; a deleted reference is gone.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_GetReference.html
    Reference: https://docs.aws.amazon.com/omics/latest/dev/create-reference-store.html
    """
    omics = ctx.client("omics")
    fasta = _genome()
    size = len(fasta)
    store_id, ref_id = _imported_reference(ctx, fasta)

    meta = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)
    want_md5 = hashlib.md5(fasta).hexdigest()
    assert meta["md5"] == want_md5, f"metadata md5 {meta['md5']!r} != md5 of the uploaded FASTA {want_md5!r}"
    source = meta["files"]["source"]
    assert source["contentLength"] == size, f"source contentLength {source['contentLength']!r}, expected {size}"
    assert source["totalParts"] == 1, f"a {size}-byte reference should be one part, got {source['totalParts']!r}"

    whole = omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1)
    got = whole["payload"].read()
    assert got == fasta, f"part 1 without a range: {len(got)} bytes, expected the {size} uploaded bytes"

    # a leading slice, a suffix, an open tail and a span wholly past the end
    for rng in ("0-9", "-10", f"{size - 10}-", f"{size + 50}-{size + 60}"):
        resp = omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, range=rng)
        data = resp["payload"].read()
        headers = resp["ResponseMetadata"]["HTTPHeaders"]
        status = resp["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 200, f"range {rng!r}: HTTP {status!r}, expected 200"
        assert data == fasta, f"range {rng!r}: {len(data)} bytes {data[:24]!r}, expected all {size} bytes"
        assert "content-range" not in headers, f"range {rng!r}: unexpected Content-Range {headers.get('content-range')!r}"
        assert headers.get("content-length") == str(size), (
            f"range {rng!r}: Content-Length {headers.get('content-length')!r}, expected {size}"
        )

    omics.delete_reference(referenceStoreId=store_id, id=ref_id)
    _until_reference_gone(ctx, omics, store_id, ref_id)
    after = {
        "metadata": _refusal(lambda: omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)),
        "read": _refusal(lambda: omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1)),
        "delete": _refusal(lambda: omics.delete_reference(referenceStoreId=store_id, id=ref_id)),
    }
    gone = ("ResourceNotFoundException", "The specified reference does not exist.")
    for what, got_err in after.items():
        assert got_err == gone, f"{what} on the deleted reference returned {got_err!r}, expected {gone!r}; all: {after!r}"


def _genome() -> bytes:
    """Two short contigs with a fixed 70-column wrap, built from a deterministic recurrence."""
    alphabet = "GATC"
    out = []
    for name, length, seed in (("seqOne", 210, 3), ("seqTwo", 95, 11)):
        bases = "".join(alphabet[(seed * k + k // 3) % 4] for k in range(length))
        out.append(f">{name}\n" + "\n".join(bases[i:i + 70] for i in range(0, length, 70)) + "\n")
    return "".join(out).encode()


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


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _until_reference_gone(ctx, omics, store_id: str, ref_id: str) -> None:
    timeout_s = _budget_s(ctx, 120.0, 30)
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            last = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            if timeout_s < 120.0:
                raise TimeoutError(
                    f"reference still readable after delete, status {last!r}"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError(f"reference still readable after delete, status {last!r}")
        time.sleep(2)


def _imported_reference(ctx, fasta: bytes) -> tuple[str, str]:
    """A bucket, a role omics can assume to read it, a reference store and one COMPLETED import."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    omics = ctx.client("omics")

    bucket = ctx.unique_name("sim2real-omics-rng-").lower()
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

    role = ctx.unique_name("sim2real-omics-rng-")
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
