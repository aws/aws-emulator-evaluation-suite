"""presigned-artifact-job-completes-after-one-device-succeeds-and-one-declines."""
from __future__ import annotations

import hashlib
import json
import ssl
import time
import urllib.error
import urllib.request
from xml.etree import ElementTree

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "presigned-artifact-job-completes-after-one-device-succeeds-and-one-declines"
GROUP = "jobs"
SERVICES = ["iot", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}
# A forced job delete finishes in the background, in about two minutes.
_JOB_DELETE_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str) -> tuple[int, bytes]:
    """GET ``url`` as a device would, returning the status and the body."""
    req = urllib.request.Request(ctx.endpoint_url(url), method="GET")
    try:
        with urllib.request.urlopen(req, context=_ssl_context(ctx.http_verify), timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 45.0)))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _job_gone(ctx, iot, job_id: str) -> None:
    """Wait, backing off, until the job no longer reads; raise if it outlasts the wait."""
    end = _deadline(ctx, _JOB_DELETE_WAIT_S)
    pause = 2.0
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"job {job_id} still reads after its forced delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_job(ctx, iot, job_id: str) -> None:
    """Force-delete the job and wait until it is gone, so its role and bucket outlive it."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _job_gone(ctx, iot, job_id)


def _create_job(iot, role_arn: str, granted: list[str], **kwargs) -> dict:
    """CreateJob, retried while a new role, or its grant on the ``granted`` URLs, propagates."""
    waits = {f"Permission denied when attempting to assume role {role_arn}."} | {
        f"Permission denied when attempting to use role {role_arn} to access s3 url {url}."
        for url in granted
    }
    for attempt in range(8):
        try:
            return iot.create_job(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or err.get("Message") not in waits:
                raise
            if attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("unreachable")


def _queued(ctx, jobs, thing: str, job_id: str) -> None:
    end = _deadline(ctx, 90.0)
    while True:
        queued = jobs.get_pending_job_executions(thingName=thing).get("queuedJobs", [])
        if any(j.get("jobId") == job_id for j in queued):
            return
        if time.monotonic() > end:
            raise AssertionError(f"no queued execution of the job reached {thing}: {queued!r}")
        time.sleep(2.0)


def _download_artifact(ctx, jobs, thing: str, job_id: str) -> tuple[int, bytes, dict]:
    """Read the device's job document and download its artifact URL.

    A new role's object read can lag its creation, so a 403 re-reads the document and retries.
    """
    status, body, doc = 0, b"", {}
    for attempt in range(8):
        execution = jobs.describe_job_execution(
            jobId=job_id, thingName=thing, includeJobDocument=True
        )["execution"]
        doc = json.loads(execution["jobDocument"])
        status, body = _fetch(ctx, doc["artifactUrl"])
        if status != 403:
            return status, body, doc
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return status, body, doc


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A job whose S3-held document carries a presigned-URL placeholder hands each device a URL
    that downloads the private artifact, and COMPLETES once one device SUCCEEDED and one REJECTED.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/create-manage-jobs.html
    """
    iot = ctx.client("iot")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    jobs = ctx.client(
        "iot-jobs-data",
        endpoint_url=ctx.endpoint_url(
            iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
        ),
    )

    bucket = ctx.unique_name("sim2real-xsvc-iotart-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    artifact_key = "firmware/image.bin"
    artifact = f"image built for {bucket}\n".encode() * 64
    s3.put_object(Bucket=bucket, Key=artifact_key, Body=artifact)
    digest = hashlib.sha256(artifact).hexdigest()

    job_id = ctx.unique_name("sim2real-xsvc-iotjob-")
    role = ctx.unique_name("sim2real-xsvc-iotdl-")
    policy_name = "read-artifact"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, policy_name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _job_gone(ctx, iot, job_id))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/{artifact_key}",
            }],
        }),
    )

    placeholder_url = f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{artifact_key}"
    doc_key = "jobs/install.json"
    s3.put_object(
        Bucket=bucket,
        Key=doc_key,
        Body=json.dumps({
            "operation": "install",
            "build": bucket,
            "artifactUrl": "${aws:iot:s3-presigned-url-v2:" + placeholder_url + "}",
        }).encode(),
    )

    things = []
    for label in ("accepts", "declines"):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        things.append((name, iot.create_thing(thingName=name)["thingArn"]))
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n),
                                 "ResourceNotFoundException"))
    (accepting, accepting_arn), (declining, declining_arn) = things

    ctx.on_cleanup(lambda: _drop_job(ctx, iot, job_id))
    _create_job(
        iot,
        role_arn,
        [placeholder_url],
        jobId=job_id,
        targets=[accepting_arn, declining_arn],
        targetSelection="SNAPSHOT",
        documentSource=f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{doc_key}",
        presignedUrlConfig={"roleArn": role_arn, "expiresInSec": 300},
        tags=[_TAG],
    )

    _queued(ctx, jobs, accepting, job_id)
    _queued(ctx, jobs, declining, job_id)

    started = jobs.start_next_pending_job_execution(thingName=accepting)["execution"]
    assert started["jobId"] == job_id, f"the device started job {started['jobId']!r}"
    status, body, doc = _download_artifact(ctx, jobs, accepting, job_id)
    assert doc["build"] == bucket and doc["operation"] == "install", (
        f"the device's document does not carry the S3 object's fields: {doc!r}"
    )
    assert "${" not in doc["artifactUrl"], (
        f"the device received the placeholder unresolved: {doc['artifactUrl']!r}"
    )
    assert status == 200, f"the presigned artifact URL answered {status}: {body[:300]!r}"
    assert hashlib.sha256(body).hexdigest() == digest, (
        f"the presigned URL served {len(body)} bytes that differ from the {len(artifact)} uploaded"
    )

    unsigned = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{artifact_key}", bucket, artifact_key
    )
    plain_status, plain_body = _fetch(ctx, unsigned)
    assert plain_status == 403, (
        f"the private artifact without a signature answered {plain_status}: {plain_body[:300]!r}"
    )
    error = ElementTree.fromstring(plain_body)
    assert (error.findtext("Code"), error.findtext("Message")) == ("AccessDenied", "Access Denied"), (
        f"the unsigned read was refused with {plain_body[:300]!r}"
    )

    jobs.update_job_execution(
        jobId=job_id, thingName=accepting, status="SUCCEEDED",
        statusDetails={"sha256": digest},
    )
    jobs.update_job_execution(
        jobId=job_id, thingName=declining, status="REJECTED",
        statusDetails={"reason": "declined-by-operator"},
    )

    end = _deadline(ctx, 240.0)
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        if job["status"] == "COMPLETED":
            break
        if time.monotonic() > end:
            raise AssertionError(f"job never reached COMPLETED: {job['status']!r} "
                                 f"{job.get('jobProcessDetails')!r}")
        time.sleep(2.0)
    counts = job["jobProcessDetails"]
    assert (counts.get("numberOfSucceededThings"), counts.get("numberOfRejectedThings")) == (1, 1), (
        f"the completed job counts {counts!r}, expected one succeeded and one rejected thing"
    )
    assert job["presignedUrlConfig"] == {"roleArn": role_arn, "expiresInSec": 300}, (
        f"the job reads back presignedUrlConfig {job['presignedUrlConfig']!r}"
    )

    accepted = iot.describe_job_execution(jobId=job_id, thingName=accepting)["execution"]
    declined = iot.describe_job_execution(jobId=job_id, thingName=declining)["execution"]
    assert (accepted["status"], accepted["statusDetails"]["detailsMap"]) == (
        "SUCCEEDED", {"sha256": digest}
    ), f"the accepting thing's execution reads {accepted!r}"
    assert (declined["status"], declined["statusDetails"]["detailsMap"]) == (
        "REJECTED", {"reason": "declined-by-operator"}
    ), f"the declining thing's execution reads {declined!r}"

    _drop_job(ctx, iot, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
