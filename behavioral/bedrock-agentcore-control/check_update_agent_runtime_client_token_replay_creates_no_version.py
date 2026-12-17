"""update-agent-runtime-client-token-replay-creates-no-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-agent-runtime-client-token-replay-creates-no-version"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

# A runtime's code serves HTTP on port 8080: GET /ping for health, POST /invocations for work.
_SERVER = """\
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Agent(BaseHTTPRequestHandler):
    def _reply(self, code, payload):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/ping":
            self._reply(200, b'{"status": "Healthy"}')
        else:
            self._reply(404, b"{}")

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size) if size else b"{}"
        self._reply(200 if self.path == "/invocations" else 404, body)

    def log_message(self, *args):
        return


ThreadingHTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _client_token(ctx, hint: str) -> str:
    """An idempotency token of 33 to 256 letters and digits."""
    raw = ctx.unique_name(f"tok{hint}") + ctx.unique_name("x")
    return "".join(c for c in raw if c.isalnum()).ljust(40, "0")


def _code_bucket(ctx) -> tuple[str, str]:
    """A bucket holding one zipped Python handler; returns (bucket, key)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-artok-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SERVER)
    key = "bundle/app.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=archive.getvalue())
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    return bucket, key


def _execution_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-artok-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    groups = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                                       "logs:DescribeLogStreams"],
         "Resource": [groups, f"{groups}:log-stream:*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="read-bundle", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-bundle"), "NoSuchEntity"))
    return arn


def _when_role_usable(fn):
    """Call fn, retrying (at most 8 times, backing off) while the new role is not yet accepted."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] in ("ValidationException", "AccessDeniedException") and (
                "role" in err.get("Message", "").lower())
            if not pending or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _settled(ctx, bac, runtime_id: str) -> dict:
    """GetAgentRuntime once the runtime leaves CREATING/UPDATING."""
    left = ctx.time_left()
    budget_s = 240.0 if left is None else max(30.0, min(240.0, left - 120.0))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = bac.get_agent_runtime(agentRuntimeId=runtime_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _remove_runtime(bac, runtime_id: str, budget_s: float = 300.0) -> None:
    """Delete the runtime and wait until a read no longer finds it, so its role outlives it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            status = bac.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                bac.delete_agent_runtime(agentRuntimeId=runtime_id)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime still present after {budget_s}s (status {status!r})")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _reap_runtime_logs(logs, runtime_id: str, budget_s: float = 90.0) -> None:
    """Delete the runtime's log groups until three reads in a row find none."""
    prefix = f"/aws/bedrock-agentcore/runtimes/{runtime_id}"
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        names = [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]]
        clean = 0 if names else clean + 1
        for group in names:
            _gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"runtime log groups keep reappearing under {prefix!r}")
            time.sleep(2.0)


def _versions(bac, runtime_id: str) -> set:
    found = set()
    for page in bac.get_paginator("list_agent_runtime_versions").paginate(agentRuntimeId=runtime_id):
        found.update(r["agentRuntimeVersion"] for r in page["agentRuntimes"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAgentRuntime replayed with an earlier clientToken and identical parameters succeeds
    without applying again: no version is added and the later update stays current.
    """
    bac = ctx.client("bedrock-agentcore-control")
    bucket, key = _code_bucket(ctx)
    role_arn = _execution_role(ctx, bucket)
    artifact = {"codeConfiguration": {
        "code": {"s3": {"bucket": bucket, "prefix": key}},
        "runtime": "PYTHON_3_12",
        "entryPoint": ["app.py"],
    }}
    name = "".join(c for c in ctx.unique_name("sim2real_artok_") if c.isalnum() or c == "_")[:48]

    created = _when_role_usable(lambda: bac.create_agent_runtime(
        agentRuntimeName=name, agentRuntimeArtifact=artifact, roleArn=role_arn,
        networkConfiguration={"networkMode": "PUBLIC"}, tags={"sim2real": CHECK},
    ))
    runtime_id = created["agentRuntimeId"]
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda rid=runtime_id: _reap_runtime_logs(logs, rid))
    ctx.on_cleanup(lambda rid=runtime_id: _remove_runtime(bac, rid))
    base = _settled(ctx, bac, runtime_id)
    assert base["status"] == "READY", (
        f"the runtime settled in {base['status']!r} ({base.get('failureReason')!r}), expected 'READY'"
    )

    def update(client_token: str, text: str) -> dict:
        return bac.update_agent_runtime(
            agentRuntimeId=runtime_id, agentRuntimeArtifact=artifact, roleArn=role_arn,
            networkConfiguration={"networkMode": "PUBLIC"}, description=text,
            clientToken=client_token,
        )

    first_token = _client_token(ctx, "a")
    first = update(first_token, "revision one")
    after_first = _settled(ctx, bac, runtime_id)
    assert after_first["status"] == "READY", f"after the first update the runtime is {after_first['status']!r}"
    assert after_first["agentRuntimeVersion"] == first["agentRuntimeVersion"], (
        f"the first update answered version {first['agentRuntimeVersion']!r} but the runtime is at "
        f"{after_first['agentRuntimeVersion']!r}"
    )

    second = update(_client_token(ctx, "b"), "revision two")
    after_second = _settled(ctx, bac, runtime_id)
    assert after_second["status"] == "READY", f"after the second update the runtime is {after_second['status']!r}"
    assert int(second["agentRuntimeVersion"]) == int(first["agentRuntimeVersion"]) + 1, (
        f"a fresh token made version {second['agentRuntimeVersion']!r} after "
        f"{first['agentRuntimeVersion']!r}, expected the next one"
    )

    replay = update(first_token, "revision one")
    assert replay["agentRuntimeId"] == runtime_id, "the replay answered another runtime id"
    # The replay reports the runtime's current version rather than minting the next one.
    assert replay["agentRuntimeVersion"] == second["agentRuntimeVersion"], (
        f"the replay answered version {replay['agentRuntimeVersion']!r}, expected the current "
        f"{second['agentRuntimeVersion']!r} and no new version"
    )
    current = _settled(ctx, bac, runtime_id)
    assert current["agentRuntimeVersion"] == second["agentRuntimeVersion"], (
        f"after the replay the runtime is at version {current['agentRuntimeVersion']!r}, expected the "
        f"later update's {second['agentRuntimeVersion']!r}"
    )
    assert current.get("description") == "revision two", (
        f"after the replay the description is {current.get('description')!r}, expected the later one"
    )
    expected = {base["agentRuntimeVersion"], first["agentRuntimeVersion"], second["agentRuntimeVersion"]}
    listed = _versions(bac, runtime_id)
    assert listed == expected, f"ListAgentRuntimeVersions shows {sorted(listed)!r}, expected {sorted(expected)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
