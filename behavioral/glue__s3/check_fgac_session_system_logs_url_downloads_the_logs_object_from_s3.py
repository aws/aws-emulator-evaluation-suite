"""fgac-session-system-logs-url-downloads-the-logs-object-from-s3."""
from __future__ import annotations

import json
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fgac-session-system-logs-url-downloads-the-logs-object-from-s3"
GROUP = "system-logs"
SERVICES = ["glue", "s3"]

_GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_SESSION_ENDED = {"STOPPED", "FAILED", "TIMEOUT"}
_LINES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what, budget_s):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _left(ctx, wanted):
    remaining = ctx.time_left()
    return wanted if remaining is None else max(30.0, min(wanted, remaining - 120.0))


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-sesslog-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _session_role(ctx, iam, bucket, caller_arn):
    """The session's runtime role, also trusted by the caller to confirm its grants are served."""
    name = ctx.unique_name("sim2real-xsvc-sesslog-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": caller_arn}, "Action": "sts:AssumeRole"},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY),
                             "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "lakeformation:GetDataAccess", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="input-read", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="input-read"),
                             "NoSuchEntity"))
    return arn


def _grants_live(ctx, role_arn, bucket, key):
    """Read the input object as the role, so the session starts only once IAM serves the grants."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="grant-check",
                                DurationSeconds=900)["Credentials"]
            as_role = ctx.client("s3", creds={"aws_access_key_id": c["AccessKeyId"],
                                              "aws_secret_access_key": c["SecretAccessKey"],
                                              "aws_session_token": c["SessionToken"]})
            as_role.head_object(Bucket=bucket, Key=key)
            return
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] not in ("AccessDenied", "403"):
                raise
            time.sleep(min(2 ** attempt, 16))


def _end_session(ctx, glue, sid):
    """Stop the session, wait until it has ended, then delete it."""
    try:
        status = glue.get_session(Id=sid)["Session"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return
        raise
    if status not in _SESSION_ENDED:
        _poll(lambda: glue.get_session(Id=sid)["Session"]["Status"],
              lambda s: s not in ("PROVISIONING",), f"session {sid} out of provisioning",
              _left(ctx, 300.0))
        glue.stop_session(Id=sid)
        _poll(lambda: glue.get_session(Id=sid)["Session"]["Status"],
              lambda s: s in _SESSION_ENDED, f"session {sid} stopped", _left(ctx, 300.0))
    glue.delete_session(Id=sid)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """GetSystemLogsForSession on a live fine-grained access session that read an S3 object returns
    a presigned Amazon S3 URL under the session's system logs path that downloads a text/plain log
    object naming the session, and the session stays READY.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/debugging-fgac-jobs-sessions.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _bucket(ctx, s3)
    input_key = "input/words.txt"
    s3.put_object(Bucket=bucket, Key=input_key, Body="\n".join(_LINES).encode())
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    role_arn = _session_role(ctx, iam, bucket, caller)
    _grants_live(ctx, role_arn, bucket, input_key)

    sid = ctx.unique_name("sim2real-xsvc-sesslog-")
    glue.create_session(
        Id=sid,
        Role=role_arn,
        Command={"Name": "glueetl", "PythonVersion": "3"},
        GlueVersion="5.0",
        WorkerType="G.1X",
        NumberOfWorkers=4,
        IdleTimeout=15,
        DefaultArguments={"--enable-lakeformation-fine-grained-access": "true"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _end_session(ctx, glue, sid))

    ready = _poll(lambda: glue.get_session(Id=sid)["Session"],
                  lambda s: s["Status"] in {"READY"} | _SESSION_ENDED, f"session {sid} ready",
                  _left(ctx, 600.0))
    assert ready["Status"] == "READY", (
        f"session ended {ready['Status']!r} before READY: {ready.get('ErrorMessage')!r}"
    )

    code = f"print(spark.read.text('s3://{bucket}/{input_key}').count())"
    stmt_id = glue.run_statement(SessionId=sid, Code=code)["Id"]
    stmt = _poll(lambda: glue.get_statement(SessionId=sid, Id=stmt_id)["Statement"],
                 lambda s: s["State"] in ("AVAILABLE", "CANCELLED", "ERROR"),
                 f"statement {stmt_id} finished", _left(ctx, 420.0))
    out = stmt.get("Output", {})
    assert stmt["State"] == "AVAILABLE" and out.get("Status") == "ok", (
        f"statement ended {stmt['State']!r} with output {out!r}"
    )
    printed = out.get("Data", {}).get("TextPlain", "").strip()
    assert printed == str(len(_LINES)), f"statement printed {printed!r}, expected {len(_LINES)}"

    def download():
        url = glue.get_system_logs_for_session(Id=sid)["SystemLogsUrl"]
        return url, requests.get(ctx.endpoint_url(url), verify=ctx.http_verify, timeout=60)

    url, got = _poll(download, lambda p: p[1].status_code == 200 and len(p[1].content) > 0,
                     "a non-empty session system logs object", _left(ctx, 420.0))
    text = got.text
    segments = urllib.parse.unquote(urllib.parse.urlsplit(url).path).split("/")
    assert "system" in segments, f"SystemLogsUrl path has no system segment; {len(segments)} segments"
    under_system = segments[segments.index("system") + 1:]
    assert any(under_system[i:i + 2] == ["sessions", sid] for i in range(len(under_system))), (
        "SystemLogsUrl path under its system segment does not name sessions/<session id>"
    )
    ctype = got.headers.get("Content-Type")
    assert ctype == "text/plain", f"system logs object served as {ctype!r}, expected 'text/plain'"
    assert sid in text, (
        f"downloaded system logs ({len(text.splitlines())} lines) never name the session id"
    )
    after = glue.get_session(Id=sid)["Session"]["Status"]
    assert after == "READY", f"session is {after!r} after the logs download, expected 'READY'"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
