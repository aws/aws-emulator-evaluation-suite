"""get-reference-range-past-content-length-serves-whole-file."""
from __future__ import annotations

import hashlib
import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-reference-range-past-content-length-serves-whole-file"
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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetReference does not refuse a digits-only Range past the reference's content length, or a
    reversed one: it ignores the header and serves the whole source file, byte for byte as imported."""
    omics = ctx.client("omics")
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
    source = meta["files"]["source"]
    assert (source["contentLength"], source["totalParts"]) == (len(_FASTA), 1), (
        f"source file metadata {source!r} does not describe the {len(_FASTA)}-byte single-part upload"
    )
    assert meta["md5"] == hashlib.md5(_FASTA).hexdigest(), f"md5 {meta['md5']!r} is not the uploaded file's"

    def read(**kw) -> bytes:
        return omics.get_reference(referenceStoreId=store_id, id=ref_id, partNumber=1, **kw)["payload"].read()

    size = source["contentLength"]
    whole = read()
    assert whole == _FASTA, f"an unranged read returned {whole!r}, expected {_FASTA!r}"
    past_end = read(range=f"{size + 100}-{size + 200}")
    assert past_end == _FASTA, f"a range past the {size}-byte file returned {past_end!r}, expected the whole file"
    reversed_range = read(range="9-2")
    assert reversed_range == _FASTA, f"a reversed range returned {reversed_range!r}, expected the whole file"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
