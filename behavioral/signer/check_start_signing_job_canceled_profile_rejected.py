"""start-signing-job-canceled-profile-rejected."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-signing-job-canceled-profile-rejected"
GROUP = "rejected-input"
SERVICES = ["signer"]

PLATFORM = "AWSLambda-SHA384-ECDSA"
ARCHIVE_KEY = "bundle/function.zip"
JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _error(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", "def handler(event, context):\n    return {'signed': True}\n")
    return raw.getvalue()


def _make_bucket(s3, ctx, name: str) -> None:
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drop_bucket(s3, name: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": doomed}).get("Errors", [])
            if errors:
                raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:3]!r}")
    s3.delete_bucket(Bucket=name)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return keys


def _settled_job(ctx, signer, job_id: str) -> dict:
    """Describe the job until it leaves InProgress, backing off from 2 s."""
    left = ctx.time_left()
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        job = signer.describe_signing_job(jobId=job_id)
        if job["status"] != "InProgress":
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"the signing job stayed InProgress for {budget:.0f}s: {job!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _profile_status(ctx, signer, name: str, want: str) -> str:
    """Read the profile's status until it shows ``want`` or the bounded wait ends."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status = signer.get_signing_profile(profileName=name)["status"]
        if status == want or time.monotonic() > deadline:
            return status
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSigningJob on a Canceled signing profile is refused with ValidationException and writes
    nothing, while the identical request on an Active profile of the same platform signs.
    """
    signer = ctx.client("signer")
    s3 = ctx.client("s3")

    active = ctx.unique_name("sim2real_live_").replace("-", "_")
    ctx.on_cleanup(
        _teardown(lambda p=active: signer.cancel_signing_profile(profileName=p), "ResourceNotFoundException")
    )
    signer.put_signing_profile(profileName=active, platformId=PLATFORM, tags={"sim2real": CHECK})

    retired = ctx.unique_name("sim2real_gone_").replace("-", "_")
    ctx.on_cleanup(
        _teardown(lambda p=retired: signer.cancel_signing_profile(profileName=p), "ResourceNotFoundException")
    )
    signer.put_signing_profile(profileName=retired, platformId=PLATFORM, tags={"sim2real": CHECK})
    signer.cancel_signing_profile(profileName=retired)
    state = _profile_status(ctx, signer, retired, "Canceled")
    assert state == "Canceled", f"the cancelled profile reads {state!r}"

    source = ctx.unique_name("sim2real-sjcp-src-").lower()
    _make_bucket(s3, ctx, source)
    ctx.on_cleanup(_teardown(lambda b=source: _drop_bucket(s3, b), "NoSuchBucket"))
    target = ctx.unique_name("sim2real-sjcp-dst-").lower()
    _make_bucket(s3, ctx, target)
    ctx.on_cleanup(_teardown(lambda b=target: _drop_bucket(s3, b), "NoSuchBucket"))
    for bucket in (source, target):
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=source, VersioningConfiguration={"Status": "Enabled"})
    version = s3.put_object(Bucket=source, Key=ARCHIVE_KEY, Body=_archive())["VersionId"]
    assert isinstance(version, str) and version and version != "null", (
        f"PutObject on a versioned bucket returned VersionId {version!r}"
    )
    origin = {"s3": {"bucketName": source, "key": ARCHIVE_KEY, "version": version}}

    code, message = _error(
        lambda: signer.start_signing_job(
            source=origin,
            destination={"s3": {"bucketName": target, "prefix": "refused/"}},
            profileName=retired,
            clientRequestToken=ctx.unique_name("sim2real-tok-"),
        )
    )
    assert code == "ValidationException", (
        f"StartSigningJob on a Canceled profile answered {code!r}: {message!r}"
    )
    expected = f"Signing profile with name: {retired} is in state Canceled"
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # The refusal left the profile Canceled rather than reactivating it.
    after = signer.get_signing_profile(profileName=retired)["status"]
    assert after == "Canceled", f"after the refused job the profile reads {after!r}"

    # Positive control: the identical request on the Active profile signs the same archive.
    job_id = signer.start_signing_job(
        source=origin,
        destination={"s3": {"bucketName": target, "prefix": "accepted/"}},
        profileName=active,
        clientRequestToken=ctx.unique_name("sim2real-tok-"),
    )["jobId"]
    ctx.on_cleanup(
        _teardown(
            lambda j=job_id: signer.revoke_signature(jobId=j, reason="check teardown"),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(job_id, str) and JOB_ID.match(job_id), (
        f"StartSigningJob returned a jobId that is not a UUID: {job_id!r}"
    )
    job = _settled_job(ctx, signer, job_id)
    assert job["status"] == "Succeeded", (
        f"the control job ended {job['status']!r}: {job.get('statusReason')!r}"
    )
    assert job["profileName"] == active, f"the control job names profile {job['profileName']!r}"
    signed_key = job["signedObject"]["s3"]["key"]
    accepted = _keys_under(s3, target, "accepted/")
    assert accepted == [signed_key], (
        f"expected only the signed object {signed_key!r} under accepted/, found {accepted!r}"
    )

    # Effect absent, read after the control job completed: nothing landed under the refused prefix.
    refused = _keys_under(s3, target, "refused/")
    assert refused == [], f"the refused request wrote {refused!r} under refused/"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
