"""stop-runtime-session-on-pinned-endpoint-restarts-on-its-version."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-runtime-session-on-pinned-endpoint-restarts-on-its-version"
GROUP = "runtime-version-routing"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "s3"]

# Agent source shipped in each zip: every POST answers the label written into that zip and how
# many requests this process has served, so an answer names the package and the process behind it.
_AGENT = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

LABEL = "@LABEL@"
SERVED = [0]


class Handler(BaseHTTPRequestHandler):
    def _reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._reply(200 if self.path == "/ping" else 404, {"status": "Healthy"})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if size:
            self.rfile.read(size)
        SERVED[0] += 1
        self._reply(200, {"label": LABEL, "served": SERVED[0]})

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""

_PREFIX = "sim2real-xsvc-stop-"


def _gone_ok(undo, *gone):
    """Cleanup that runs ``undo`` and accepts only the resource's own not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(ctx, probe, what, cap_s):
    """Poll ``probe`` (returns ``(done, value)``) until done, bounded by ``cap_s`` and the budget."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + cap
    pause = 1.0
    while True:
        done, value = probe()
        if done:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _zip(label):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent.py", _AGENT.replace("@LABEL@", label))
    return buf.getvalue()


def _runtime_gone(control, holder):
    """Refuse to tear down what the runtime uses while the runtime still exists."""
    rid = holder.get("id")
    if not rid:
        return
    try:
        got = control.get_agent_runtime(agentRuntimeId=rid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    raise AssertionError(f"runtime still {got['status']!r}; its role and code bucket are kept")


def _bucket(ctx, s3, control, holder):
    name = ctx.unique_name(_PREFIX).lower()[:63]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _empty_and_delete():
        _runtime_gone(control, holder)
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, control, holder, bucket):
    name = ctx.unique_name(_PREFIX)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _delete_role():
        _runtime_gone(control, holder)
        _gone_ok(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime-code"),
            "NoSuchEntity",
        )()
        _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_delete_role)
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="runtime-code", PolicyDocument=json.dumps(access))
    return arn


def _artifact(bucket, key):
    return {
        "codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_13",
            "entryPoint": ["agent.py"],
        }
    }


def _runtime_settled(ctx, control, rid):
    def _probe():
        got = control.get_agent_runtime(agentRuntimeId=rid)
        return got["status"] not in ("CREATING", "UPDATING"), got

    return _until(ctx, _probe, "the runtime to leave CREATING/UPDATING", 900.0)


def _endpoint_settled(ctx, control, rid, name):
    def _probe():
        got = control.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName=name)
        return got["status"] not in ("CREATING", "UPDATING"), got

    return _until(ctx, _probe, f"endpoint {name} to leave CREATING/UPDATING", 600.0)


def _drop_endpoint(ctx, control, rid, name):
    """Delete a named endpoint and wait until it reads as not found."""
    try:
        if _endpoint_settled(ctx, control, rid, name)["status"] != "DELETING":
            control.delete_agent_runtime_endpoint(agentRuntimeId=rid, endpointName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _absent():
        try:
            got = control.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True, "absent"
            raise
        return False, got["status"]

    _until(ctx, _absent, f"endpoint {name} to be deleted", 600.0)


def _drop_runtime(ctx, control, rid):
    """Delete the runtime and wait until it is gone, so its role and code outlive it."""
    try:
        if _runtime_settled(ctx, control, rid)["status"] != "DELETING":
            control.delete_agent_runtime(agentRuntimeId=rid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _absent():
        try:
            got = control.get_agent_runtime(agentRuntimeId=rid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True, "absent"
            raise
        return False, got["status"]

    _until(ctx, _absent, "the runtime to be deleted", 600.0)


def _reap_runtime_logs(ctx, logs, holder):
    """Delete every log group the runtime's endpoints wrote until three reads find none."""
    rid = holder.get("id")
    if not rid:
        return
    prefix = f"/aws/bedrock-agentcore/runtimes/{rid}-"
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 5.0)))
    clean = 0
    while clean < 3:
        found = [
            g["logGroupName"]
            for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
            for g in page["logGroups"]
        ]
        if found:
            clean = 0
            for group in found:
                _gone_ok(
                    lambda g=group: logs.delete_log_group(logGroupName=g),
                    "ResourceNotFoundException",
                )()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} kept reappearing: {found!r}")
            time.sleep(2.0)


def _create_runtime(ctx, control, logs, holder, bucket, key, role_arn):
    ctx.on_cleanup(lambda h=holder: _reap_runtime_logs(ctx, logs, h))
    name = "sim2real_pin_" + uuid.uuid4().hex[:20]
    pause = 2.0
    for attempt in range(10):
        try:
            made = control.create_agent_runtime(
                agentRuntimeName=name,
                agentRuntimeArtifact=_artifact(bucket, key),
                roleArn=role_arn,
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is refused until IAM lets the service assume it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    rid = made["agentRuntimeId"]
    holder["id"] = rid
    ctx.on_cleanup(lambda r=rid: _drop_runtime(ctx, control, r))
    # The id is the runtime's own name followed by a 10-character suffix.
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", rid), (
        f"runtime id {rid!r} does not extend its name {name!r} with a 10-character suffix"
    )
    return made


def _ask(data, arn, session, qualifier):
    """Invoke once through ``qualifier`` on ``session`` and return the agent's JSON answer."""
    pause = 1.0
    for attempt in range(10):
        try:
            got = data.invoke_agent_runtime(
                agentRuntimeArn=arn,
                qualifier=qualifier,
                runtimeSessionId=session,
                contentType="application/json",
                accept="application/json",
                payload=b'{"q": "which"}',
            )
            return json.loads(got["response"].read())
        except ClientError as exc:
            # A session still starting answers a retryable conflict.
            if exc.response["Error"]["Code"] != "RetryableConflictException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("no answer after 10 attempts")


def _session(tag):
    return f"sim2real-{tag}-{uuid.uuid4().hex}"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StopRuntimeSession through a pinned endpoint ends only that session: the next call on its id
    starts a fresh process still on the pinned version's code, and a DEFAULT session keeps its process.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-sessions.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    holder = {}
    bucket = _bucket(ctx, s3, control, holder)
    s3.put_object(Bucket=bucket, Key="code/old.zip", Body=_zip("old-code"))
    s3.put_object(Bucket=bucket, Key="code/new.zip", Body=_zip("new-code"))
    role_arn = _role(ctx, iam, control, holder, bucket)

    made = _create_runtime(ctx, control, logs, holder, bucket, "code/old.zip", role_arn)
    rid, arn = made["agentRuntimeId"], made["agentRuntimeArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:runtime/{re.escape(rid)}",
        arn,
    ), f"runtime ARN has an unexpected form: {arn!r}"
    v1 = made["agentRuntimeVersion"]
    assert re.fullmatch(r"[1-9][0-9]{0,4}", v1), f"runtime version {v1!r} is not numeric"
    ready = _runtime_settled(ctx, control, rid)
    assert ready["status"] == "READY", f"runtime settled {ready['status']!r}, expected READY"

    control.create_agent_runtime_endpoint(
        agentRuntimeId=rid, name="held", agentRuntimeVersion=v1, tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(lambda r=rid: _drop_endpoint(ctx, control, r, "held"))
    held = _endpoint_settled(ctx, control, rid, "held")
    assert (held["status"], held.get("liveVersion")) == ("READY", v1), (
        f"endpoint settled {held['status']!r} on {held.get('liveVersion')!r}"
    )

    updated = control.update_agent_runtime(
        agentRuntimeId=rid,
        agentRuntimeArtifact=_artifact(bucket, "code/new.zip"),
        roleArn=role_arn,
        networkConfiguration={"networkMode": "PUBLIC"},
        protocolConfiguration={"serverProtocol": "HTTP"},
    )
    v2 = updated["agentRuntimeVersion"]
    assert re.fullmatch(r"[1-9][0-9]{0,4}", v2), f"updated version {v2!r} is not numeric"
    assert int(v2) > int(v1), f"the update moved version {v1!r} to {v2!r}"
    after = _runtime_settled(ctx, control, rid)
    assert after["status"] == "READY", f"update settled {after['status']!r}, expected READY"

    def _default_on_v2():
        ep = control.get_agent_runtime_endpoint(agentRuntimeId=rid, endpointName="DEFAULT")
        return ep["status"] == "READY" and ep.get("liveVersion") == v2, ep.get("liveVersion")

    _until(ctx, _default_on_v2, "DEFAULT to serve the new version", 600.0)

    pinned_session, default_session = _session("held"), _session("dflt")
    first = _ask(data, arn, pinned_session, "held")
    second = _ask(data, arn, pinned_session, "held")
    assert (first["label"], second["label"]) == ("old-code", "old-code"), (
        f"the pinned endpoint answered from {first['label']!r} then {second['label']!r}"
    )
    assert second["served"] == first["served"] + 1, (
        f"two calls on one session reached different processes: {first!r} then {second!r}"
    )
    other = _ask(data, arn, default_session, "DEFAULT")
    assert other["label"] == "new-code", f"DEFAULT answered from {other['label']!r}"

    stopped = data.stop_runtime_session(
        agentRuntimeArn=arn, runtimeSessionId=pinned_session, qualifier="held"
    )
    assert stopped["runtimeSessionId"] == pinned_session, (
        "StopRuntimeSession echoed a different session id"
    )

    restarted = _ask(data, arn, pinned_session, "held")
    assert restarted["label"] == "old-code", (
        f"the stopped session restarted on {restarted['label']!r}, not the pinned version's code"
    )
    assert restarted["served"] == 1, (
        f"after StopRuntimeSession the session still reached its old process: {restarted!r}"
    )
    kept = _ask(data, arn, default_session, "DEFAULT")
    assert (kept["label"], kept["served"]) == ("new-code", other["served"] + 1), (
        f"stopping the pinned session disturbed the DEFAULT session: {other!r} then {kept!r}"
    )

    data.stop_runtime_session(
        agentRuntimeArn=arn, runtimeSessionId=pinned_session, qualifier="held"
    )
    data.stop_runtime_session(
        agentRuntimeArn=arn, runtimeSessionId=default_session, qualifier="DEFAULT"
    )
    _drop_endpoint(ctx, control, rid, "held")
    _drop_runtime(ctx, control, rid)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
