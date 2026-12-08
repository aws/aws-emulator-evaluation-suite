"""list-reference-import-jobs-on-deleted-store-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-reference-import-jobs-on-deleted-store-rejected"
GROUP = "import-jobs"
SERVICES = ["omics"]

_OMICS_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_FINISHED = {"COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED"}
_DIGITS = re.compile(r"^[0-9]{10,36}$")


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ListReferenceImportJobs lists a store's completed import with its role and times, honours a
    status filter, and once the store is deleted the same listing is refused as not found.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_ListReferenceImportJobs.html
    Reference: https://docs.aws.amazon.com/omics/latest/dev/create-reference-store.html
    """
    omics = ctx.client("omics")
    store_id, job_id, ref_id, role_arn = _completed_import(ctx)

    jobs = _jobs(omics, store_id)
    matching = [j for j in jobs if j["id"] == job_id]
    assert len(matching) == 1, f"the import job appears {len(matching)} times in ListReferenceImportJobs, expected once"
    job = matching[0]
    seen = {k: job.get(k) for k in ("referenceStoreId", "roleArn", "status")}
    want = {"referenceStoreId": store_id, "roleArn": role_arn, "status": "COMPLETED"}
    assert seen == want, f"listed import job fields {seen!r}, expected {want!r}"
    created, finished = job.get("creationTime"), job.get("completionTime")
    assert created is not None and finished is not None, (
        f"a completed job lists creationTime {created!r} and completionTime {finished!r}; both are expected"
    )
    assert finished >= created, f"completionTime {finished!r} precedes creationTime {created!r}"

    done_ids = [j["id"] for j in _jobs(omics, store_id, {"status": "COMPLETED"})]
    assert job_id in done_ids, f"status filter COMPLETED left the completed job out ({len(done_ids)} listed)"
    failed_ids = [j["id"] for j in _jobs(omics, store_id, {"status": "FAILED"})]
    assert job_id not in failed_ids, "status filter FAILED listed the completed job"

    _remove_reference(ctx, omics, store_id, ref_id)
    omics.delete_reference_store(id=store_id)
    stores = _store_ids(omics)
    assert store_id not in stores, "ListReferenceStores still lists the deleted reference store"

    got = _refused(lambda: omics.list_reference_import_jobs(referenceStoreId=store_id))
    missing = ("ResourceNotFoundException", "The specified reference store does not exist.")
    assert got == missing, f"listing import jobs of the deleted store gave {got!r}, expected {missing!r}"


def _digits_shape(value: str) -> str:
    return re.sub(r"[0-9]", "9", value)


def _jobs(omics, store_id: str, flt: dict | None = None) -> list[dict]:
    args = {"referenceStoreId": store_id}
    if flt:
        args["filter"] = flt
    found: list[dict] = []
    for page in omics.get_paginator("list_reference_import_jobs").paginate(**args):
        found.extend(page.get("importJobs") or [])
    return found


def _store_ids(omics) -> set[str]:
    ids: set[str] = set()
    for page in omics.get_paginator("list_reference_stores").paginate():
        # a listing with no stores omits the member entirely
        ids.update(s["id"] for s in page.get("referenceStores") or [])
    return ids


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a successful answer {answer!r}")


def _limit(ctx, most: float, spare: float) -> float:
    """Seconds a wait may take: ``most``, cut to the run's time left less ``spare``, floor 20 s."""
    left = ctx.time_left()
    return most if left is None else max(20.0, min(most, left - spare))


def _swallow(undo, *absent: str):
    """Run ``undo`` in cleanup; only the resource's own not-found codes are accepted."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _completed_import(ctx) -> tuple[str, str, str, str]:
    """An own bucket, role and store with one finished import; (store, job, reference, role arn)."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    omics = ctx.client("omics")

    bucket = ctx.unique_name("sim2real-rij-src-").lower()
    # outside us-east-1, S3 requires the bucket's Region as its LocationConstraint
    config = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)

    def empty_then_delete() -> None:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_swallow(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = b">segment1\nTTGACCGTAAGCTTAGGCATCCGATAGCTA\nGGCTAACGTTAGCAATCGGATCCAATG\n"
    s3.put_object(Bucket=bucket, Key="seq/segment.fa", Body=body)

    role = ctx.unique_name("sim2real-rij-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_OMICS_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="segment-read", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _swallow(lambda: iam.delete_role_policy(RoleName=role, PolicyName="segment-read"), "NoSuchEntity")
    )

    store_id = omics.create_reference_store(name=ctx.unique_name("sim2real-rij-store-"), tags={"sim2real": CHECK})["id"]
    assert _DIGITS.match(store_id), f"reference store id has shape {_digits_shape(store_id)!r}, expected 10-36 digits"
    ctx.on_cleanup(_swallow(lambda: omics.delete_reference_store(id=store_id), "ResourceNotFoundException"))

    # fixed-wait: IAM gives no signal for when a new role can be assumed by the omics principal
    time.sleep(10)
    job_id = omics.start_reference_import_job(
        referenceStoreId=store_id,
        roleArn=role_arn,
        sources=[{"sourceFile": f"s3://{bucket}/seq/segment.fa", "name": ctx.unique_name("sim2real-rij-ref-")}],
    )["id"]
    assert _DIGITS.match(job_id), f"import job id has shape {_digits_shape(job_id)!r}, expected 10-36 digits"
    # once the store is gone its jobs read as not found
    ctx.on_cleanup(_swallow(lambda: _settled(ctx, omics, store_id, job_id), "ResourceNotFoundException"))
    job = _settled(ctx, omics, store_id, job_id)
    assert job["status"] == "COMPLETED", f"import job finished {job['status']!r} ({job.get('statusMessage')!r})"
    ref_id = job["sources"][0]["referenceId"]
    assert _DIGITS.match(ref_id), f"reference id has shape {_digits_shape(ref_id)!r}, expected 10-36 digits"
    ctx.on_cleanup(lambda: _remove_reference(ctx, omics, store_id, ref_id))
    return store_id, job_id, ref_id, role_arn


def _settled(ctx, omics, store_id: str, job_id: str) -> dict:
    """Poll the import job until its status is terminal."""
    until = time.monotonic() + _limit(ctx, 600.0, 60.0)
    while True:
        job = omics.get_reference_import_job(referenceStoreId=store_id, id=job_id)
        if job["status"] in _FINISHED:
            return job
        if time.monotonic() > until:
            raise AssertionError(f"import job still {job['status']!r} at the end of its wait")
        time.sleep(2)


def _remove_reference(ctx, omics, store_id: str, ref_id: str) -> None:
    """Delete the reference, then poll its metadata until not-found so its store can be deleted."""
    try:
        omics.delete_reference(referenceStoreId=store_id, id=ref_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + _limit(ctx, 120.0, 20.0)
    while True:
        try:
            state = omics.get_reference_metadata(referenceStoreId=store_id, id=ref_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"reference still readable as {state!r} after its delete")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
