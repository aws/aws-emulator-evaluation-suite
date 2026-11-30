"""overlapping-invocations-each-open-their-own-log-stream."""
from __future__ import annotations

import io
import json
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "overlapping-invocations-each-open-their-own-log-stream"
GROUP = "execution-environment-streams"
SERVICES = ["lambda", "logs"]

_PARALLEL = 3
# The handler holds each invocation open so the parallel calls cannot share one environment.
_HOLD_S = 8

_HANDLER = """
import time


def handler(event, context):
    time.sleep(event["hold"])
    return {"request_id": context.aws_request_id, "stream": context.log_stream_name}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hold.py", _HANDLER)
    return buf.getvalue()


def _starts_in(logs, group: str, stream: str) -> list[str]:
    """The request ids of every START record in one stream, oldest first."""
    ids: list[str] = []
    token = None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        page = logs.get_log_events(**kw)
        for e in page["events"]:
            if e["message"].startswith("START RequestId: "):
                ids.append(e["message"].split()[2])
        if page["nextForwardToken"] == token:
            return ids
        token = page["nextForwardToken"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Invocations that overlap in time run in separate execution environments, each writing to a
    log stream of its own: every stream holds exactly one START, for the invocation that named it.
    """
    lam = ctx.client("lambda", config=Config(read_timeout=90, retries={"max_attempts": 1}))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-ov-")
    role = ctx.unique_name("sim2real-xsvc-ov-role-")
    group = f"/aws/lambda/{fn}"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC), "NoSuchEntity"
    ))
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="hold.handler",
                Code={"ZipFile": _bundle()}, Timeout=30, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates it.
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    def call(_):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"hold": _HOLD_S}).encode())
        assert "FunctionError" not in resp, f"handler failed: {resp['Payload'].read()!r}"
        return json.loads(resp["Payload"].read())

    with ThreadPoolExecutor(max_workers=_PARALLEL) as pool:
        results = list(pool.map(call, range(_PARALLEL)))

    rids = {r["request_id"] for r in results}
    streams = {r["stream"] for r in results}
    assert len(rids) == _PARALLEL, f"expected {_PARALLEL} distinct request ids, got {len(rids)}"
    assert len(streams) == _PARALLEL, (
        f"{_PARALLEL} overlapping invocations reported {len(streams)} distinct log streams"
    )

    expected = {r["stream"]: [r["request_id"]] for r in results}
    deadline = time.monotonic() + 120
    while True:
        seen = {}
        for s in streams:
            try:
                seen[s] = _starts_in(logs, group, s)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                seen[s] = []
        if all(seen[s] for s in streams):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"not every stream received its START record in 120s; counts "
                f"{sorted(len(v) for v in seen.values())!r}"
            )
        time.sleep(3)
    assert seen == expected, (
        "each stream must hold exactly the START of the invocation that reported it; "
        f"mismatched streams: {sum(1 for s in streams if seen[s] != expected[s])}"
    )

    listed = {
        s["logStreamName"]
        for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
        for s in page["logStreams"]
    }
    assert streams <= listed, (
        f"{len(streams - listed)} reported stream(s) missing from DescribeLogStreams of the group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
