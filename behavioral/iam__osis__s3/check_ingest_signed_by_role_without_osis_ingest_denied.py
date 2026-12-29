"""ingest-signed-by-role-without-osis-ingest-denied."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid

import botocore.auth
import botocore.awsrequest
import botocore.credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-signed-by-role-without-osis-ingest-denied"
GROUP = "permission-chain"
SERVICES = ["iam", "osis", "s3"]

_PATH = "/events"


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


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 120.0))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _pipeline_status(osis, name: str) -> str:
    return osis.get_pipeline(PipelineName=name)["Pipeline"]["Status"]


def _await_active(ctx, osis, name: str) -> None:
    deadline = time.monotonic() + _left(ctx, 1200.0)
    while True:
        status = _pipeline_status(osis, name)
        if status == "ACTIVE":
            return
        assert status != "CREATE_FAILED", f"pipeline {name} went to CREATE_FAILED, expected ACTIVE"
        assert time.monotonic() < deadline, f"pipeline {name} is {status!r} at the deadline, not ACTIVE"
        time.sleep(2)


def _remove_pipeline(osis, name: str) -> None:
    """Delete once the pipeline is settled, then wait until it is gone so its role outlives it."""
    deadline = time.monotonic() + 600
    settled = {"ACTIVE", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED", "STOP_FAILED"}
    while True:
        try:
            status = _pipeline_status(osis, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in settled:
            osis.delete_pipeline(PipelineName=name)
            break
        if status == "DELETING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline {name} still {status!r}; it was not deleted")
        time.sleep(2)
    while True:
        try:
            _pipeline_status(osis, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline {name} is still listed after its delete")
        time.sleep(2)


def _create_pipeline(ctx, osis, name: str, body: str) -> None:
    """CreatePipeline; a role IAM has not yet propagated is refused as one it cannot assume."""
    delay = 2.0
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
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _post(ctx, url: str, body: bytes, creds) -> tuple[int | None, str]:
    """POST ``body`` SigV4-signed for osis with ``creds``; status None when no answer came."""
    req = botocore.awsrequest.AWSRequest(
        method="POST", url=url, data=body, headers={"Content-Type": "application/json"}
    )
    botocore.auth.SigV4Auth(creds, "osis", ctx.region).add_auth(req)
    prepared = req.prepare()
    raw = urllib.request.Request(prepared.url, data=body, headers=dict(prepared.headers), method="POST")
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _post_when_served(ctx, url: str, body: bytes, creds) -> tuple[int, str]:
    """POST once the new ingest host answers at all; its DNS record can trail ACTIVE."""
    deadline = time.monotonic() + _left(ctx, 600.0)
    while True:
        status, text = _post(ctx, url, body, creds)
        if status is not None and status not in (502, 503, 504):
            return status, text
        assert time.monotonic() < deadline, f"ingest host gave no answer before the deadline: {status!r}"
        time.sleep(2)


def _sink_markers(s3, bucket: str) -> set[str]:
    """Every ``marker`` value written to the sink bucket, one JSON event per line."""
    found: set[str] = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            data = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            for line in data.splitlines():
                if line.strip():
                    found.add(json.loads(line).get("marker", ""))
    return found


def _await_marker(ctx, s3, bucket: str, marker: str) -> set[str]:
    deadline = time.monotonic() + _left(ctx, 420.0)
    while True:
        seen = _sink_markers(s3, bucket)
        if marker in seen:
            return seen
        assert time.monotonic() < deadline, f"event {marker} never reached the sink; it holds {sorted(seen)!r}"
        time.sleep(2)


def _session(sts, role_arn: str, session_name: str) -> dict:
    """AssumeRole; a new role's trust policy is refused as AccessDenied until it propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "AccessDenied":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError(f"AssumeRole of the caller role never succeeded for session {session_name}")


def _creds(session: dict):
    c = session["Credentials"]
    return botocore.credentials.Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])


def _sink_config(bucket: str, role_arn: str, region: str) -> str:
    return f"""version: "2"
gated-ingest:
  source:
    http:
      path: "{_PATH}"
  sink:
    - s3:
        aws:
          sts_role_arn: "{role_arn}"
          region: "{region}"
        bucket: "{bucket}"
        object_key:
          path_prefix: "events/"
        codec:
          ndjson:
        threshold:
          event_count: 1
          event_collect_timeout: "60s"
"""


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A role whose IAM policy lacks osis:Ingest gets 403 at the pipeline ingest endpoint; once
    osis:Ingest is granted the same role's event is accepted and delivered to the S3 sink.
    """
    iam = ctx.client("iam")
    osis = ctx.client("osis")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")
    region = ctx.region

    bucket = ctx.unique_name("sim2real-xsvc-gate-").lower()
    location = {} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    sink_role = ctx.unique_name("sim2real-xsvc-sink-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "osis-pipelines.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    sink_arn = iam.create_role(
        RoleName=sink_role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=sink_role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=sink_role, PolicyName="write-sink",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }],
        }),
    )

    name = ctx.unique_name("sim2real-xsvc-")
    ctx.on_cleanup(_teardown(lambda n=name: _remove_pipeline(osis, n), "ResourceNotFoundException"))
    _create_pipeline(ctx, osis, name, _sink_config(bucket, sink_arn, region))
    _await_active(ctx, osis, name)
    pipeline = osis.get_pipeline(PipelineName=name)["Pipeline"]
    pipeline_arn = pipeline["PipelineArn"]
    assert re.fullmatch(rf"arn:[^:]+:osis:{re.escape(region)}:{ctx.account}:pipeline/{re.escape(name)}", pipeline_arn), (
        f"PipelineArn has an unexpected form: {pipeline_arn!r}"
    )
    hosts = pipeline.get("IngestEndpointUrls") or []
    assert len(hosts) == 1, f"an ACTIVE pipeline lists {len(hosts)} ingest URL(s), expected 1"
    url = ctx.endpoint_url(hosts[0]) + _PATH

    env = ctx.subprocess_env()
    run_creds = botocore.credentials.Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    control = str(uuid.uuid4())
    status, text = _post_when_served(ctx, url, json.dumps([{"marker": control}]).encode(), run_creds)
    assert status == 200, f"a POST signed by a caller allowed osis:Ingest answered {status}: {text!r}"
    _await_marker(ctx, s3, bucket, control)

    caller_role = ctx.unique_name("sim2real-xsvc-caller-")
    caller_trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    caller_arn = iam.create_role(
        RoleName=caller_role, AssumeRolePolicyDocument=json.dumps(caller_trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=caller_role: _drop_role(iam, r), "NoSuchEntity"))
    read_only = {
        "Effect": "Allow",
        "Action": "osis:GetPipeline",
        "Resource": pipeline_arn,
    }
    iam.put_role_policy(
        RoleName=caller_role, PolicyName="caller",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [read_only]}),
    )

    session = _session(sts, caller_arn, "ingest")
    assumed = session["AssumedRoleUser"]["Arn"]
    assert assumed == re.sub(r":iam::", ":sts::", caller_arn).replace(":role/", ":assumed-role/") + "/ingest", (
        f"AssumeRole returned an unexpected session ARN form for the caller role: {assumed!r}"
    )
    role_creds = _creds(session)

    refused = str(uuid.uuid4())
    status, text = _post_when_served(ctx, url, json.dumps([{"marker": refused}]).encode(), role_creds)
    assert (status, text) == (403, "403 Forbidden"), (
        f"a POST signed by a role without osis:Ingest answered {status}: {text!r}"
    )

    iam.put_role_policy(
        RoleName=caller_role, PolicyName="caller",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [read_only, {"Effect": "Allow", "Action": "osis:Ingest", "Resource": pipeline_arn}],
        }),
    )
    granted = str(uuid.uuid4())
    payload = json.dumps([{"marker": granted}]).encode()
    delay = 2.0
    for attempt in range(10):
        # A fresh session each time: the endpoint keeps answering a session it refused with 403.
        fresh = _session(sts, caller_arn, f"granted-{attempt}")
        status, text = _post(ctx, url, payload, _creds(fresh))
        # The added statement is refused with the same 403 until IAM propagates it.
        if status != 403 or attempt == 9:
            break
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    assert status == 200, f"after granting osis:Ingest the role's POST answered {status}: {text!r}"
    seen = _await_marker(ctx, s3, bucket, granted)
    assert {control, granted} <= seen, f"the sink should hold both accepted events: {sorted(seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
