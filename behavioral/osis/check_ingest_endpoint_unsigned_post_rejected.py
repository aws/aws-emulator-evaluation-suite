"""ingest-endpoint-unsigned-post-rejected."""
from __future__ import annotations

import json
import re
import socket
import time
import urllib.parse
import uuid

import botocore.auth
import botocore.awsrequest
import botocore.credentials
import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-endpoint-unsigned-post-rejected"
GROUP = "ingest-authentication"
SERVICES = ["osis"]

_SOURCE_PATH = "/events"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_sink(ctx) -> tuple[str, str]:
    """An S3 bucket and a role the pipeline assumes to write into it."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-osis-sink-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-osis-writer-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "osis-pipelines.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="write-sink",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }],
        }),
    )
    return bucket, arn


def _drop_role(iam, role: str) -> None:
    try:
        names = iam.list_role_policies(RoleName=role)["PolicyNames"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for policy in names:
        _teardown(lambda p=policy: iam.delete_role_policy(RoleName=role, PolicyName=p), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left in {bucket}: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _config(bucket: str, role_arn: str, region: str) -> str:
    return (
        'version: "2"\n'
        "events-to-s3:\n"
        "  source:\n"
        "    http:\n"
        f'      path: "{_SOURCE_PATH}"\n'
        "  sink:\n"
        "    - s3:\n"
        f'        bucket: "{bucket}"\n'
        "        object_key:\n"
        '          path_prefix: "received/"\n'
        "        codec:\n"
        "          ndjson:\n"
        "        threshold:\n"
        "          event_count: 1\n"
        '          event_collect_timeout: "60s"\n'
        "        aws:\n"
        f'          sts_role_arn: "{role_arn}"\n'
        f'          region: "{region}"\n'
    )


def _status(osis, name: str) -> str:
    return osis.get_pipeline(PipelineName=name)["Pipeline"]["Status"]


def _await_active(ctx, osis, name: str, budget_s: float) -> None:
    """Poll until the pipeline is ACTIVE; raise if creation fails or the budget runs out."""
    deadline = time.monotonic() + min(budget_s, ctx.time_left())
    while True:
        status = _status(osis, name)
        if status == "ACTIVE":
            return
        assert status != "CREATE_FAILED", f"pipeline {name} reached CREATE_FAILED, expected ACTIVE"
        assert time.monotonic() < deadline, f"pipeline {name} still {status!r} at the deadline, expected ACTIVE"
        time.sleep(2)


def _await_settled(ctx, osis, name: str, budget_s: float) -> None:
    """Poll until the pipeline is in a state DeletePipeline accepts; raise if the budget runs out."""
    settled = {"ACTIVE", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED", "STOP_FAILED"}
    deadline = time.monotonic() + min(budget_s, ctx.time_left())
    while True:
        status = _status(osis, name)
        if status in settled:
            return
        assert time.monotonic() < deadline, f"pipeline {name} still {status!r} at the deadline; not deleted"
        time.sleep(2)


def _drop_pipeline(ctx, osis, name: str) -> None:
    """Delete the pipeline once it is settled and wait until GetPipeline no longer finds it."""
    try:
        _await_settled(ctx, osis, name, 900)
        osis.delete_pipeline(PipelineName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        try:
            _status(osis, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipeline {name} was still present 900s after DeletePipeline")


def _create_pipeline(ctx, osis, name: str, body: str) -> None:
    # A role created moments ago may not yet be assumable by the service: retry a bounded number of times.
    for attempt in range(10):
        try:
            osis.create_pipeline(
                PipelineName=name,
                MinUnits=1,
                MaxUnits=1,
                PipelineConfigurationBody=body,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            error = exc.response["Error"]
            propagating = error["Code"] == "ValidationException" and "Unable to assume the STS role" in error["Message"]
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _await_dns(ctx, url: str, budget_s: float) -> None:
    """Wait until the published ingest host resolves; its record can lag the ACTIVE status."""
    host = urllib.parse.urlsplit(url).hostname
    deadline = time.monotonic() + min(budget_s, ctx.time_left())
    pause = 2.0
    while True:
        try:
            socket.getaddrinfo(host, 443)
            return
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"ingest host published by the ACTIVE pipeline never resolved: {exc}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _post(ctx, url: str, payload: bytes, *, signed: bool) -> requests.Response:
    headers = {"Content-Type": "application/json"}
    if signed:
        env = ctx.subprocess_env()
        creds = botocore.credentials.Credentials(
            env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
        )
        req = botocore.awsrequest.AWSRequest(method="POST", url=url, data=payload, headers=headers)
        botocore.auth.SigV4Auth(creds, "osis", ctx.region).add_auth(req)
        headers = dict(req.headers.items())
    return requests.post(url, data=payload, headers=headers, timeout=30, verify=ctx.http_verify)


def _event(marker: str) -> bytes:
    return json.dumps([{"marker": marker, "kind": "probe"}]).encode()


def _sink_markers(s3, bucket: str) -> list[str]:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="received/"):
        for obj in page.get("Contents", []):
            for line in s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().splitlines():
                if line.strip():
                    found.append(json.loads(line).get("marker"))
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ACTIVE pipeline's HTTP ingest endpoint refuses a POST that carries no Signature Version 4
    signature and never delivers its event to the sink, while the same POST signed is accepted and
    delivered, so an endpoint that ingests unauthenticated data fails.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/configure-client.html
    """
    osis = ctx.client("osis")
    s3 = ctx.client("s3")
    bucket, role_arn = _make_sink(ctx)

    name = ctx.unique_name("sim2real-ing-")
    _create_pipeline(ctx, osis, name, _config(bucket, role_arn, ctx.region))
    ctx.on_cleanup(lambda n=name: _drop_pipeline(ctx, osis, n))
    _await_active(ctx, osis, name, 1500)

    urls = osis.get_pipeline(PipelineName=name)["Pipeline"].get("IngestEndpointUrls") or []
    assert len(urls) == 1, f"an ACTIVE public pipeline lists {len(urls)} ingest URL(s), expected 1"
    # The published value is a bare host named after the pipeline: <pipeline-name>-<id>.<region>.osis.<domain>.
    host_shape = rf"{re.escape(name)}-[a-z0-9]+\.{re.escape(ctx.region)}\.osis\.[a-z0-9.-]+(:\d+)?"
    assert re.fullmatch(host_shape, urls[0]), (
        f"published ingest URL is not a bare <pipeline-name>-<id>.{ctx.region}.osis host: {urls[0]!r}"
    )
    url = ctx.endpoint_url(urls[0]) + _SOURCE_PATH
    _await_dns(ctx, url, 600)

    before, unsigned, after = (f"{tag}-{uuid.uuid4()}" for tag in ("before", "unsigned", "after"))

    first = _post(ctx, url, _event(before), signed=True)
    assert first.status_code == 200, f"signed POST answered {first.status_code}: {first.text!r}"

    refused = _post(ctx, url, _event(unsigned), signed=False)
    assert refused.status_code == 401, (
        f"unsigned POST answered {refused.status_code} {refused.text!r} headers={dict(refused.headers)!r}"
    )
    assert refused.text == "401 Unauthorized", f"unsigned POST refusal body is {refused.text!r}"

    second = _post(ctx, url, _event(after), signed=True)
    assert second.status_code == 200, f"signed POST after the refusal answered {second.status_code}: {second.text!r}"

    # Ordering barrier: the sink flushes each accepted event on arrival (event_count: 1), so an
    # unsigned event the endpoint had accepted would land no later than the signed one sent after it.
    # Poll (2 s between reads) until both signed events are in the sink, then grade its contents.
    deadline = time.monotonic() + min(600, ctx.time_left())
    seen = _sink_markers(s3, bucket)
    while not {before, after} <= set(seen):
        assert unsigned not in seen, f"the refused unsigned event reached the sink: {seen!r}"
        assert time.monotonic() < deadline, f"signed events never reached the sink; it holds {seen!r}"
        time.sleep(2)
        seen = _sink_markers(s3, bucket)
    assert sorted(seen) == sorted([before, after]), (
        f"sink holds {seen!r}, expected exactly the two signed events and not the refused one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
