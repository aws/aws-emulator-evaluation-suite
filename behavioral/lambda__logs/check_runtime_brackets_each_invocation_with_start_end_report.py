"""runtime-brackets-each-invocation-with-start-end-report."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-brackets-each-invocation-with-start-end-report"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_MEMORY_MB = 192

_SOURCE = """
def handler(event, context):
    print("relayed line " + str(event["n"]) + " for " + context.aws_request_id)
    return {"request": context.aws_request_id}
"""


def _teardown(undo, *gone: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 4.0,
                    budget_s: float = 40.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent, raising past the budget."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _lambda_role(ctx) -> str:
    """A role Lambda may assume, holding only the managed basic execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-brk-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = f"arn:{arn.split(':')[1]}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _lines_naming(logs, group: str, request_id: str) -> list:
    """Every event in ``group`` whose text holds ``request_id``; empty while the group is absent."""
    out = []
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{request_id}"')
        for page in pages:
            out.extend(page["events"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


def _by_kind(events: list, request_id: str) -> dict:
    kinds: dict = {}
    for ev in events:
        text = ev["message"].rstrip("\n")
        for kind in ("START", "END", "REPORT"):
            if text.startswith(f"{kind} RequestId: {request_id}"):
                kinds.setdefault(kind, []).append(ev)
        if text.startswith("relayed line "):
            kinds.setdefault("relay", []).append(ev)
    return kinds


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each invocation's handler output reaches CloudWatch Logs between exactly one START and one
    END line for its request id, followed by one REPORT line giving the configured memory size.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-brk-")
    group = f"/aws/lambda/{fn}"

    role_arn = _lambda_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    # A new role is not assumable at once; Lambda refuses it until IAM has propagated.
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _zip(_SOURCE)},
                                Timeout=30, MemorySize=_MEMORY_MB, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    requests = {}
    for n in (1, 2):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"n": n}))
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"invocation {n} failed: {body!r}"
        requests[n] = body["request"]
    assert requests[1] != requests[2], f"two invocations shared one request id ({len(set(requests.values()))} distinct)"

    for n, rid in requests.items():
        deadline = time.monotonic() + 120
        kinds = _by_kind(_lines_naming(logs, group, rid), rid)
        while not {"START", "END", "REPORT", "relay"} <= set(kinds):
            assert time.monotonic() < deadline, (
                f"invocation {n}: line kinds seen after 120s: {sorted(kinds)!r}")
            time.sleep(3)
            kinds = _by_kind(_lines_naming(logs, group, rid), rid)
        counts = {k: len(v) for k, v in kinds.items()}
        assert counts == {"START": 1, "END": 1, "REPORT": 1, "relay": 1}, (
            f"invocation {n}: lines per kind {counts!r}, expected one of each")

        start, end, report, relay = (kinds[k][0] for k in ("START", "END", "REPORT", "relay"))
        assert relay["message"].rstrip("\n") == f"relayed line {n} for {rid}", (
            f"invocation {n}: handler line relayed as {relay['message']!r}")
        streams = {e["logStreamName"] for e in (start, end, report, relay)}
        assert len(streams) == 1, f"invocation {n}: its lines are spread over {len(streams)} streams"
        assert start["timestamp"] <= relay["timestamp"] <= end["timestamp"] <= report["timestamp"], (
            f"invocation {n}: timestamps START={start['timestamp']} relay={relay['timestamp']} "
            f"END={end['timestamp']} REPORT={report['timestamp']} are not in bracket order")
        assert start["message"].rstrip("\n") == f"START RequestId: {rid} Version: $LATEST", (
            f"invocation {n}: START line is {start['message']!r}")
        assert end["message"].rstrip("\n") == f"END RequestId: {rid}", (
            f"invocation {n}: END line is {end['message']!r}")
        fields = [f.strip() for f in report["message"].split("\t") if f.strip()]
        assert f"Memory Size: {_MEMORY_MB} MB" in fields, (
            f"invocation {n}: REPORT fields {fields!r} do not give Memory Size: {_MEMORY_MB} MB")
        names = {f.split(":", 1)[0] for f in fields[1:]}
        assert {"Duration", "Billed Duration", "Max Memory Used"} <= names, (
            f"invocation {n}: REPORT field names {sorted(names)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
