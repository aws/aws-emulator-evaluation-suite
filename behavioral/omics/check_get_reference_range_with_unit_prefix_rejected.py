"""get-reference-range-with-unit-prefix-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "get-reference-range-with-unit-prefix-rejected"
GROUP = "overly-permissive"
SERVICES = ["omics"]

_FASTA = b">chrSim\nACGTTGCAACGTTGCAACGTTGCAACGTTGCAACGTTGCAACGTTGCA\nTTGGCCAATTGGCCAATTGGCCAA\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, status) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"expected GetReference to be refused, it returned {result!r}")


def _wait_for(read, done, what: str, budget_s: float, ctx):
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 60) if left else budget_s)
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not finish in time; last read {got!r}")
        time.sleep(2)


def _source_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-omref-").lower()[:63]
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="genome.fasta", Body=_FASTA)
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key="genome.fasta"))
    return bucket


def _import_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-omref-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-source", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-source"),
                             "NoSuchEntity"))
    # fixed-wait: a new role is not yet assumable by the service; the import reads it asynchronously
    time.sleep(15)
    return role["Role"]["Arn"]


def _delete_reference(omics, store_id: str, ref_id: str) -> None:
    try:
        omics.delete_reference(referenceStoreId=store_id, id=ref_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            meta = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if meta["status"] == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"reference still {meta['status']!r} after its delete")


def _imported_reference(ctx, omics, store_id: str, role_arn: str, bucket: str) -> str:
    job = omics.start_reference_import_job(
        referenceStoreId=store_id, roleArn=role_arn,
        sources=[{"sourceFile": f"s3://{bucket}/genome.fasta", "name": ctx.unique_name("sim2real-ref-"),
                  "tags": {"sim2real": CHECK}}],
    )
    job_id = job["id"]
    done = _wait_for(lambda: omics.get_reference_import_job(referenceStoreId=store_id, id=job_id),
                     lambda j: j["status"] in ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED"),
                     "reference import job", 1200, ctx)
    ref_id = done["sources"][0].get("referenceId")
    if ref_id:
        ctx.on_cleanup(lambda: _delete_reference(omics, store_id, ref_id))
    assert done["status"] == "COMPLETED", (
        f"reference import ended {done['status']!r}: {done.get('statusMessage')!r} "
        f"{done['sources'][0].get('statusMessage')!r}"
    )
    return ref_id


def _fai_line() -> bytes:
    """The samtools faidx row of the one-sequence source: name, bases, offset, line bases, line width."""
    header, first, *rest = _FASTA.split(b"\n")
    bases = len(first) + sum(len(line) for line in rest)
    name = header[1:].decode()
    return f"{name}\t{bases}\t{len(header) + 1}\t{len(first)}\t{len(first) + 1}\n".encode()


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetReference refuses an HTTP-style "bytes=" Range, a part number of 0 and an unknown file kind
    with ValidationException naming the violated constraint, while it serves the source and index."""
    omics = ctx.client("omics")
    # the SDK would refuse partNumber=0 locally; the service's own refusal is the subject here
    raw = ctx.client("omics", config=Config(parameter_validation=False))
    bucket = _source_bucket(ctx)
    role_arn = _import_role(ctx, bucket)

    store = omics.create_reference_store(name=ctx.unique_name("sim2real-omref-store-"),
                                         tags={"sim2real": CHECK})
    store_id = store["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_reference_store(id=store_id), "ResourceNotFoundException"))

    ref_id = _imported_reference(ctx, omics, store_id, role_arn, bucket)
    meta = _wait_for(lambda: omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id),
                     lambda m: m["status"] != "IMPORTING", "reference activation", 300, ctx)
    assert meta["status"] == "ACTIVE", f"imported reference is {meta['status']!r}, expected 'ACTIVE'"

    def read(**kw) -> bytes:
        return raw.get_reference(referenceStoreId=store_id, id=ref_id, **kw)["payload"].read()

    # positive controls: the legal neighbours of each refused input
    source = read(partNumber=1, range="0-3")
    assert source == _FASTA, f"partNumber=1 with a digits-only range returned {source!r}, expected {_FASTA!r}"
    index = read(partNumber=1, file="INDEX")
    assert index == _fai_line(), f"the INDEX file read {index!r}, expected {_fai_line()!r}"

    got = _refusal(lambda: read(partNumber=1, range="bytes=0-3"))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'range' failed to satisfy constraint: "
                   "Member must satisfy regular expression pattern: [\\p{N}||\\p{P}]+", 400), (
        f"a 'bytes=0-3' range answered {got!r}"
    )
    got = _refusal(lambda: read(partNumber=0))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'partNumber' failed to satisfy constraint: "
                   "Member must have value greater than or equal to 1", 400), f"partNumber=0 answered {got!r}"
    got = _refusal(lambda: read(partNumber=1, file="FASTQ"))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'file' failed to satisfy constraint: "
                   "Member must satisfy enum value set: [INDEX, SOURCE]", 400), f"file=FASTQ answered {got!r}"

    # the refusals left the reference intact: an independent read still finds it ACTIVE and unchanged
    after = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)
    assert (after["status"], after["md5"]) == ("ACTIVE", meta["md5"]), (
        f"after the refusals the reference reads {after['status']!r} md5 {after['md5']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
