"""get-reference-index-file-matches-derived-faidx."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-reference-index-file-matches-derived-faidx"
GROUP = "data-plane"
SERVICES = ["omics"]

_ASSUME_BY_OMICS = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_TERMINAL_JOB = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Importing a multi-contig FASTA builds its INDEX file: GetReference file=INDEX returns one
    faidx row per contig (name to the first space, length, first-base offset, bases and bytes per line).

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_GetReference.html
    """
    omics = ctx.client("omics")
    fasta, want_index = _genome_and_index()
    store_id, ref_id = _imported_reference(ctx, fasta)

    index = omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, file="INDEX")
    got = index["payload"].read()
    assert got == want_index, f"INDEX file is {got!r}, expected {want_index!r}"

    source = omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, file="SOURCE")
    raw = source["payload"].read()
    assert raw == fasta, f"SOURCE file is {len(raw)} bytes, expected the {len(fasta)} uploaded bytes"

    files = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["files"]
    assert files["index"]["contentLength"] == len(want_index), (
        f"index contentLength {files['index']['contentLength']!r}, expected {len(want_index)}"
    )
    assert files["source"]["contentLength"] == len(fasta), (
        f"source contentLength {files['source']['contentLength']!r}, expected {len(fasta)}"
    )


def _genome_and_index() -> tuple[bytes, bytes]:
    """Three contigs of differing lengths and wraps, one with a description, and their faidx rows."""
    alphabet = "TGCA"
    contigs = (("ctgAlpha", "assembled scaffold", 130, 50, 2), ("ctgBeta", "", 64, 32, 7), ("ctgGamma", "", 41, 20, 5))
    fasta = b""
    rows = []
    for name, desc, length, wrap, seed in contigs:
        bases = "".join(alphabet[(seed * k + k // 6) % 4] for k in range(length))
        header = f">{name} {desc}\n" if desc else f">{name}\n"
        offset = len(fasta) + len(header)
        body = "\n".join(bases[i:i + wrap] for i in range(0, length, wrap)) + "\n"
        fasta += (header + body).encode()
        rows.append(f"{name}\t{length}\t{offset}\t{wrap}\t{wrap + 1}\n")
    return fasta, "".join(rows).encode()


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

    bucket = ctx.unique_name("sim2real-omics-fai-").lower()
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

    role = ctx.unique_name("sim2real-omics-fai-")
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
