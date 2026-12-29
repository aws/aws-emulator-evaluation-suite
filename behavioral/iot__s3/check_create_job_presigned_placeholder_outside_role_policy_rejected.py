"""create-job-presigned-placeholder-outside-role-policy-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-presigned-placeholder-outside-role-policy-rejected"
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


def _refusal(fn) -> dict:
    """The error ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _read_policy(bucket: str, keys: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": [f"arn:aws:s3:::{bucket}/{k}" for k in keys],
        }],
    })


def _download(ctx, jobs, thing: str, job_id: str, field: str) -> tuple[int, bytes]:
    """Download ``field`` from the device's document; a 403 re-reads it and retries."""
    status, body = 0, b""
    for attempt in range(8):
        execution = jobs.describe_job_execution(
            jobId=job_id, thingName=thing, includeJobDocument=True
        )["execution"]
        status, body = _fetch(ctx, json.loads(execution["jobDocument"])["files"][field])
        if status != 403:
            return status, body
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return status, body


@tags(
    "axis:rejection",
    "cap:c4",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """CreateJob refuses a presigned-URL placeholder for an S3 object the job role may not read,
    creates no job, and accepts the same document once the role's policy grants that object.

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

    bucket = ctx.unique_name("sim2real-xsvc-iotacl-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    granted_key, withheld_key = "parts/bootloader.bin", "parts/kernel.bin"
    contents = {
        granted_key: f"bootloader for {bucket}\n".encode() * 16,
        withheld_key: f"kernel for {bucket}\n".encode() * 24,
    }
    for key, data in contents.items():
        s3.put_object(Bucket=bucket, Key=key, Body=data)
    urls = {k: f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{k}" for k in contents}

    probe_id = ctx.unique_name("sim2real-xsvc-iotprb-")
    job_id = ctx.unique_name("sim2real-xsvc-iotjob-")
    role = ctx.unique_name("sim2real-xsvc-iotdl-")
    policy_name = "read-parts"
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
    ctx.on_cleanup(lambda: _job_gone(ctx, iot, probe_id))
    ctx.on_cleanup(lambda: _job_gone(ctx, iot, job_id))
    iam.put_role_policy(
        RoleName=role, PolicyName=policy_name, PolicyDocument=_read_policy(bucket, [granted_key])
    )

    def _placeholder(key: str) -> str:
        return "${aws:iot:s3-presigned-url-v2:" + urls[key] + "}"

    s3.put_object(
        Bucket=bucket, Key="jobs/probe.json",
        Body=json.dumps({"operation": "probe", "files": {"bootloader": _placeholder(granted_key)}}).encode(),
    )
    s3.put_object(
        Bucket=bucket, Key="jobs/flash.json",
        Body=json.dumps({
            "operation": "flash",
            "files": {"bootloader": _placeholder(granted_key), "kernel": _placeholder(withheld_key)},
        }).encode(),
    )

    thing = ctx.unique_name("sim2real-xsvc-flasher-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    def _request(jid: str, doc_key: str) -> dict:
        return {
            "jobId": jid,
            "targets": [thing_arn],
            "targetSelection": "SNAPSHOT",
            "documentSource": f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{doc_key}",
            "presignedUrlConfig": {"roleArn": role_arn, "expiresInSec": 600},
            "tags": [_TAG],
        }

    # The granted object alone is accepted first, so the role's grant is known to be in effect.
    ctx.on_cleanup(lambda: _drop_job(ctx, iot, probe_id))
    _create_job(iot, role_arn, [urls[granted_key]], **_request(probe_id, "jobs/probe.json"))
    iot.delete_job(jobId=probe_id, force=True)

    ctx.on_cleanup(lambda: _drop_job(ctx, iot, job_id))
    refused = _refusal(lambda: iot.create_job(**_request(job_id, "jobs/flash.json")))
    assert refused.get("Code") == "InvalidRequestException", (
        f"a placeholder outside the role's policy was refused with {refused!r}"
    )
    assert refused.get("Message") == (
        f"Permission denied when attempting to use role {role_arn} to access s3 url "
        f"{urls[withheld_key]}."
    ), f"the refusal's message was {refused.get('Message')!r}"
    missing = _refusal(lambda: iot.describe_job(jobId=job_id))
    assert (missing.get("Code"), missing.get("Message")) == (
        "ResourceNotFoundException", f"Job {job_id} cannot be found."
    ), f"the refused job reads as {missing!r}"

    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy_name,
        PolicyDocument=_read_policy(bucket, [granted_key, withheld_key]),
    )
    _create_job(iot, role_arn, list(urls.values()), **_request(job_id, "jobs/flash.json"))
    _queued(ctx, jobs, thing, job_id)
    jobs.update_job_execution(jobId=job_id, thingName=thing, status="IN_PROGRESS")
    for field, key in (("bootloader", granted_key), ("kernel", withheld_key)):
        status, body = _download(ctx, jobs, thing, job_id, field)
        assert (status, body) == (200, contents[key]), (
            f"the {field} URL answered {status} with {len(body)} of {len(contents[key])} bytes"
        )

    jobs.update_job_execution(jobId=job_id, thingName=thing, status="SUCCEEDED")
    end = _deadline(ctx, 240.0)
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        if job["status"] == "COMPLETED":
            break
        if time.monotonic() > end:
            raise AssertionError(f"job never reached COMPLETED: {job['status']!r}")
        time.sleep(2.0)
    assert job["jobProcessDetails"].get("numberOfSucceededThings") == 1, (
        f"the completed job counts {job['jobProcessDetails']!r}"
    )

    _drop_job(ctx, iot, job_id)
    _job_gone(ctx, iot, probe_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
