"""list-references-reflects-imported-reference-until-deleted."""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-references-reflects-imported-reference-until-deleted"
GROUP = "data-plane"
SERVICES = ["omics"]

_TRUST_OMICS = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_JOB_DONE = {"COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED"}
_NUMERIC_ID = re.compile(r"^[0-9]{10,36}$")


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
    """ListReferences lists an imported reference ACTIVE with its name, description and the md5 of
    the uploaded FASTA, its name and md5 filters select it and exclude values it does not carry, and
    it leaves the list once deleted.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_ListReferences.html
    Reference: https://docs.aws.amazon.com/omics/latest/dev/create-reference-store.html
    """
    omics = ctx.client("omics")
    fasta = _two_contigs()
    ref_name = ctx.unique_name("sim2real-lref-")
    description = "two short synthetic contigs"
    # a minute of slack either side absorbs clock skew between this host and the service
    window_start = datetime.now(timezone.utc) - timedelta(seconds=60)
    store_id, ref_id = _import_one(ctx, fasta, ref_name, description)
    window_end = datetime.now(timezone.utc) + timedelta(seconds=60)

    listed = _list_refs(omics, store_id)
    mine = [r for r in listed if r["id"] == ref_id]
    assert len(mine) == 1, f"the imported reference appears {len(mine)} times in ListReferences, expected once"
    item = mine[0]
    want_md5 = hashlib.md5(fasta).hexdigest()
    expected = {
        "referenceStoreId": store_id,
        "name": ref_name,
        "description": description,
        "md5": want_md5,
        "status": "ACTIVE",
    }
    got = {k: item.get(k) for k in expected}
    assert got == expected, f"listed reference fields {got!r}, expected {expected!r}"
    arn_shape = rf"^arn:aws[a-z-]*:omics:{re.escape(ctx.region)}:{ctx.account}:referenceStore/{store_id}/reference/{ref_id}$"
    assert re.match(arn_shape, item["arn"]), f"listed arn has shape {_shape(item['arn'])!r}, not referenceStore/<store>/reference/<id>"
    created = item.get("creationTime")
    assert isinstance(created, datetime), f"listed creationTime is {type(created).__name__}, expected a timestamp"
    assert window_start <= created <= window_end, "listed creationTime falls outside the window in which the import ran"

    by_name = [r["id"] for r in _list_refs(omics, store_id, {"name": ref_name})]
    assert by_name == [ref_id], f"name filter returned {len(by_name)} reference(s), expected only the imported one"
    by_md5 = [r["id"] for r in _list_refs(omics, store_id, {"md5": want_md5})]
    assert by_md5 == [ref_id], f"md5 filter returned {len(by_md5)} reference(s), expected only the imported one"
    other_md5 = hashlib.md5(fasta + b">contigC\nACGT\n").hexdigest()
    by_other_md5 = [r["id"] for r in _list_refs(omics, store_id, {"md5": other_md5})]
    assert by_other_md5 == [], f"an md5 no reference carries matched {len(by_other_md5)} reference(s)"
    other_name = [r["id"] for r in _list_refs(omics, store_id, {"name": ref_name + "-absent"})]
    assert other_name == [], f"a name no reference carries matched {len(other_name)} reference(s)"

    omics.delete_reference(referenceStoreId=store_id, id=ref_id)
    remaining = _poll_until_unlisted(ctx, omics, store_id, ref_id)
    assert remaining == [], f"after delete the store still lists {len(remaining)} reference(s)"
    err = _refusal(lambda: omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id))
    gone = ("ResourceNotFoundException", "The specified reference does not exist.")
    assert err == gone, f"metadata read of the deleted reference gave {err!r}, expected {gone!r}"


def _two_contigs() -> bytes:
    """A FASTA of two contigs wrapped at 60 columns, bases chosen by a fixed linear sequence."""
    bases = "ACGT"
    records = []
    for label, count, step in (("contigA", 180, 7), ("contigB", 130, 5)):
        seq = "".join(bases[(step * i * i + i) % 4] for i in range(count))
        lines = [seq[i:i + 60] for i in range(0, count, 60)]
        records.append(">" + label + "\n" + "\n".join(lines) + "\n")
    return "".join(records).encode()


def _shape(value: str) -> str:
    return re.sub(r"[0-9]", "9", value)


def _list_refs(omics, store_id: str, flt: dict | None = None) -> list[dict]:
    kwargs = {"referenceStoreId": store_id}
    if flt:
        kwargs["filter"] = flt
    out: list[dict] = []
    for page in omics.get_paginator("list_references").paginate(**kwargs):
        # an empty result omits the member entirely
        out.extend(page.get("references") or [])
    return out


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_s(ctx, ceiling: float, keep: float) -> float:
    """How long a wait may run: ``ceiling`` bounded by the time left minus ``keep``, at least 20 s."""
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(20.0, min(ceiling, left - keep))


def _poll_until_unlisted(ctx, omics, store_id: str, ref_id: str) -> list[dict]:
    """Poll ListReferences until ``ref_id`` is absent; returns what still matches (empty)."""
    stop = time.monotonic() + _wait_s(ctx, 180.0, 40.0)
    while True:
        left = [r for r in _list_refs(omics, store_id) if r["id"] == ref_id]
        if not left:
            return left
        if time.monotonic() > stop:
            raise AssertionError(f"deleted reference still listed with status {left[0].get('status')!r}")
        time.sleep(2)


def _ignore_codes(undo, *codes: str):
    """A cleanup that tolerates only the named not-found codes and raises anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _import_one(ctx, fasta: bytes, ref_name: str, description: str) -> tuple[str, str]:
    """Stage ``fasta`` in an own bucket and import it into an own store; returns (store, reference)."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    omics = ctx.client("omics")

    bucket = ctx.unique_name("sim2real-lref-src-").lower()
    # S3 takes no LocationConstraint for its default Region, us-east-1
    placement = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)

    def drop_bucket() -> None:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_ignore_codes(drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "inputs/contigs.fasta"
    s3.put_object(Bucket=bucket, Key=key, Body=fasta)

    role = ctx.unique_name("sim2real-lref-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST_OMICS),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_codes(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="fasta-read", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _ignore_codes(lambda: iam.delete_role_policy(RoleName=role, PolicyName="fasta-read"), "NoSuchEntity")
    )

    store = omics.create_reference_store(name=ctx.unique_name("sim2real-lref-store-"), tags={"sim2real": CHECK})
    store_id = store["id"]
    assert _NUMERIC_ID.match(store_id), f"reference store id has shape {_shape(store_id)!r}, expected 10-36 digits"
    ctx.on_cleanup(_ignore_codes(lambda: omics.delete_reference_store(id=store_id), "ResourceNotFoundException"))

    # fixed-wait: no API reports when a new role becomes assumable by the omics service principal
    time.sleep(10)
    started = omics.start_reference_import_job(
        referenceStoreId=store_id,
        roleArn=role_arn,
        sources=[{"sourceFile": f"s3://{bucket}/{key}", "name": ref_name, "description": description}],
    )
    job_id = started["id"]
    assert _NUMERIC_ID.match(job_id), f"import job id has shape {_shape(job_id)!r}, expected 10-36 digits"
    ctx.on_cleanup(lambda: _job_terminal(ctx, omics, store_id, job_id))
    job = _job_terminal(ctx, omics, store_id, job_id)
    assert job["status"] == "COMPLETED", f"import job ended {job['status']!r} ({job.get('statusMessage')!r})"
    ref_id = job["sources"][0]["referenceId"]
    assert _NUMERIC_ID.match(ref_id), f"reference id has shape {_shape(ref_id)!r}, expected 10-36 digits"
    ctx.on_cleanup(lambda: _drop_reference(ctx, omics, store_id, ref_id))
    return store_id, ref_id


def _job_terminal(ctx, omics, store_id: str, job_id: str) -> dict:
    """Poll the import job until it reaches a terminal status."""
    stop = time.monotonic() + _wait_s(ctx, 600.0, 60.0)
    while True:
        job = omics.get_reference_import_job(referenceStoreId=store_id, id=job_id)
        if job["status"] in _JOB_DONE:
            return job
        if time.monotonic() > stop:
            raise AssertionError(f"import job still {job['status']!r} when its wait ran out")
        time.sleep(2)


def _drop_reference(ctx, omics, store_id: str, ref_id: str) -> None:
    """Delete the reference and wait until its metadata read is not-found, so the store can go."""
    try:
        omics.delete_reference(referenceStoreId=store_id, id=ref_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + _wait_s(ctx, 120.0, 20.0)
    while True:
        try:
            status = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"reference still readable as {status!r} after its delete")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
