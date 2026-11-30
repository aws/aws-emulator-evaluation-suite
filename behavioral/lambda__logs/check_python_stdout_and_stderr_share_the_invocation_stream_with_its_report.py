"""python-stdout-and-stderr-share-the-invocation-stream-with-its-report."""

from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-stdout-and-stderr-share-the-invocation-stream-with-its-report"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

SOURCE = """\
import sys

def handler(event, context):
    print("out:" + event["tag"])
    sys.stderr.write("err:" + event["tag"] + "\\n")
    return {"rid": context.aws_request_id}
"""

BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A role Lambda may assume that can write its own logs, deleted at the end."""
    name = ctx.unique_name("sim2real-xsvc-pyrel-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=BASIC_EXEC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=BASIC_EXEC), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=kwargs["FunctionName"], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stream_events(logs, group: str, rid: str, tag: str, budget_s: float = 120.0) -> dict:
    """Poll until one stream holds the request's START, END and REPORT and both output lines."""
    deadline = time.monotonic() + budget_s
    found: dict = {}
    while time.monotonic() < deadline:
        found = {}
        try:
            pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
            for page in pages:
                for ev in page["events"]:
                    found.setdefault(ev["logStreamName"], []).append(ev["message"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        for stream, msgs in found.items():
            text = "".join(msgs)
            if (f"REPORT RequestId: {rid}" in text and f"out:{tag}" in text
                    and f"err:{tag}" in text):
                return {"stream": stream, "messages": msgs, "all": found}
        time.sleep(3)
    raise AssertionError(f"no stream of {group} gathered request {rid}'s lines in {budget_s}s; "
                         f"streams seen: {sorted(found)!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Python invocation's START, END and REPORT lines and the handler's stdout and stderr lines
    are relayed to one log stream of the function's group, each line its own event, keyed by the
    request id the Invoke response returned.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _execution_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-xsvc-pyrel-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role, Handler="main.handler",
        Code={"ZipFile": _package(SOURCE)}, MemorySize=256, Timeout=20,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    tag = ctx.unique_name("t")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": tag}).encode(), LogType="Tail")
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} with FunctionError {resp.get('FunctionError')!r}"
    )
    rid = resp["ResponseMetadata"]["RequestId"]
    body = json.loads(resp["Payload"].read())
    assert body == {"rid": rid}, f"handler saw request id {body!r}, the response carried {rid!r}"
    tail = base64.b64decode(resp["LogResult"]).decode()
    assert f"out:{tag}" in tail and f"err:{tag}" in tail, f"LogResult tail lacked a line: {tail!r}"

    got = _stream_events(logs, group, rid, tag)
    lines = [m.rstrip("\n") for m in got["messages"]]
    assert lines.count(f"out:{tag}") == 1, f"stdout line count in its stream: {lines!r}"
    assert lines.count(f"err:{tag}") == 1, f"stderr line count in its stream: {lines!r}"
    assert f"START RequestId: {rid} Version: $LATEST" in lines, f"no START line: {lines!r}"
    assert f"END RequestId: {rid}" in lines, f"no END line: {lines!r}"
    reports = [ln for ln in lines if ln.startswith(f"REPORT RequestId: {rid}\t")]
    assert len(reports) == 1, f"expected one REPORT line for the request, got {reports!r}"
    fields = dict(
        part.split(": ", 1) for part in reports[0].split("\t")[1:] if ": " in part
    )
    assert fields.get("Memory Size") == "256 MB", f"REPORT fields were {fields!r}"
    assert re.fullmatch(r"\d+ ms", fields.get("Billed Duration", "")), (
        f"REPORT Billed Duration was {fields.get('Billed Duration')!r}"
    )
    others = [s for s, msgs in got["all"].items()
              if s != got["stream"] and any(rid in m or tag in m for m in msgs)]
    assert others == [], f"request lines also landed in other streams: {others!r}"
    assert "[$LATEST]" in got["stream"], (
        f"stream name {got['stream']!r} does not carry the [$LATEST] qualifier"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
