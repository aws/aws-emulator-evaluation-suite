"""unterminated-presigned-placeholder-in-s3-job-document-rejected."""
from __future__ import annotations

import hashlib
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unterminated-presigned-placeholder-in-s3-job-document-rejected"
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


def _refusal(fn) -> dict:
    """The error ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _queued(ctx, jobs, thing: str, job_id: str) -> None:
    end = _deadline(ctx, 90.0)
    while True:
        queued = jobs.get_pending_job_executions(thingName=thing).get("queuedJobs", [])
        if any(j.get("jobId") == job_id for j in queued):
            return
        if time.monotonic() > end:
            raise AssertionError(f"no queued execution of the job reached {thing}: {queued!r}")
        time.sleep(2.0)


def _download_artifact(ctx, jobs, thing: str, job_id: str, field: str) -> tuple[int, bytes, dict]:
    """Read the device's job document and download its artifact URL.

    A new role's object read can lag its creation, so a 403 re-reads the document and retries.
    """
    status, body, doc = 0, b"", {}
    for attempt in range(8):
        execution = jobs.describe_job_execution(
            jobId=job_id, thingName=thing, includeJobDocument=True
        )["execution"]
        doc = json.loads(execution["jobDocument"])
        status, body = _fetch(ctx, doc[field])
        if status != 403:
            return status, body, doc
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return status, body, doc


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """CreateJob refuses an S3-held job document whose presigned-URL placeholder lacks its closing
    brace with InvalidRequestException, creates no job, and accepts the terminated document.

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

    bucket = ctx.unique_name("sim2real-xsvc-iotdoc-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    artifact_key = "bundles/config.tar"
    artifact = f"configuration bundle for {bucket}\n".encode() * 32
    s3.put_object(Bucket=bucket, Key=artifact_key, Body=artifact)

    job_id = ctx.unique_name("sim2real-xsvc-iotjob-")
    role = ctx.unique_name("sim2real-xsvc-iotdl-")
    policy_name = "read-bundle"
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

    thing = ctx.unique_name("sim2real-xsvc-device-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    bundle_url = f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{artifact_key}"
    placeholder = "${aws:iot:s3-presigned-url-v2:" + bundle_url
    doc_key = "jobs/apply.json"
    doc_source = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{doc_key}"

    def _put_document(url_value: str) -> None:
        s3.put_object(
            Bucket=bucket,
            Key=doc_key,
            Body=json.dumps({"operation": "apply", "bundleUrl": url_value}).encode(),
        )

    request = {
        "jobId": job_id,
        "targets": [thing_arn],
        "targetSelection": "SNAPSHOT",
        "documentSource": doc_source,
        "presignedUrlConfig": {"roleArn": role_arn, "expiresInSec": 300},
        "tags": [_TAG],
    }

    _put_document(placeholder)
    ctx.on_cleanup(lambda: _drop_job(ctx, iot, job_id))
    refused = _refusal(lambda: _create_job(iot, role_arn, [bundle_url], **request))
    assert refused.get("Code") == "InvalidRequestException", (
        f"an unterminated placeholder was refused with {refused!r}"
    )
    assert refused.get("Message") == "One or more parameters or placeholders are not terminated.", (
        f"the refusal's message was {refused.get('Message')!r}"
    )

    missing = _refusal(lambda: iot.describe_job(jobId=job_id))
    assert (missing.get("Code"), missing.get("Message")) == (
        "ResourceNotFoundException", f"Job {job_id} cannot be found."
    ), f"the refused job reads as {missing!r}"
    pending = jobs.get_pending_job_executions(thingName=thing)
    assert pending.get("queuedJobs", []) == [] and pending.get("inProgressJobs", []) == [], (
        f"the refused job left executions for the device: {pending!r}"
    )

    _put_document(placeholder + "}")
    _create_job(iot, role_arn, [bundle_url], **request)
    _queued(ctx, jobs, thing, job_id)
    jobs.start_next_pending_job_execution(thingName=thing)
    status, body, doc = _download_artifact(ctx, jobs, thing, job_id, "bundleUrl")
    assert "${" not in doc["bundleUrl"], (
        f"the device received the placeholder unresolved: {doc['bundleUrl']!r}"
    )
    assert status == 200, f"the presigned bundle URL answered {status}: {body[:300]!r}"
    assert hashlib.sha256(body).digest() == hashlib.sha256(artifact).digest(), (
        f"the presigned URL served {len(body)} bytes that differ from the {len(artifact)} uploaded"
    )
    jobs.update_job_execution(jobId=job_id, thingName=thing, status="SUCCEEDED")

    end = _deadline(ctx, 240.0)
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        if job["status"] == "COMPLETED":
            break
        if time.monotonic() > end:
            raise AssertionError(f"the accepted job never reached COMPLETED: {job['status']!r}")
        time.sleep(2.0)
    assert job["jobProcessDetails"].get("numberOfSucceededThings") == 1, (
        f"the accepted job counts {job['jobProcessDetails']!r}"
    )

    _drop_job(ctx, iot, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
