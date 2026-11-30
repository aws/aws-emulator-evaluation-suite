"""deleted-function-leaves-its-log-group-and-events-readable."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-function-leaves-its-log-group-and-events-readable"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

SOURCE = """\
def handler(event, context):
    print("note " + event["note"])
    return {"ok": True}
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


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("keep.py", source)
    return buf.getvalue()


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-keep-")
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


def _make_function(lam, **kwargs) -> None:
    """CreateFunction, retried a bounded number of times while the new role propagates."""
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


def _code(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _gone(lam, fn: str, budget_s: float = 60.0) -> None:
    """Poll GetFunction until the deleted function reads as not found."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function still readable {budget_s}s after DeleteFunction")


def _note_stream(logs, group: str, note: str, budget_s: float = 120.0) -> str:
    """The stream in which the handler's note line first appears."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            evs = logs.filter_log_events(logGroupName=group, filterPattern=f'"{note}"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            evs = []
        if evs:
            return evs[0]["logStreamName"]
        time.sleep(3)
    raise AssertionError(f"the note line never reached {group} within {budget_s}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting a Lambda function leaves its /aws/lambda log group in place: the group is still
    listed and the deleted function's events stay readable from their stream, while the function
    itself can no longer be read or invoked.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _exec_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-xsvc-keep-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _make_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role, Handler="keep.handler",
        Code={"ZipFile": _zipped(SOURCE)}, MemorySize=128, Timeout=20,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    note = ctx.unique_name("n")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"note": note}).encode())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r}, FunctionError {resp.get('FunctionError')!r}"
    )
    stream = _note_stream(logs, group, note)

    lam.delete_function(FunctionName=fn)
    _gone(lam, fn)
    code, msg = _code(lambda: lam.get_function(FunctionName=fn))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    assert (code, msg) == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"GetFunction after the delete gave {(code, msg)!r}"
    )
    code, msg = _code(lambda: lam.update_function_configuration(FunctionName=fn, Timeout=21))
    assert (code, msg) == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"UpdateFunctionConfiguration after the delete gave {(code, msg)!r}"
    )

    groups = [g["logGroupName"] for page in
              logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group)
              for g in page["logGroups"]]
    assert groups == [group], f"log groups under the function's prefix after delete: {groups!r}"
    streams = [s["logStreamName"] for s in logs.describe_log_streams(
        logGroupName=group, logStreamNamePrefix=stream)["logStreams"]]
    assert stream in streams, f"invocation stream missing after delete; listed {streams!r}"
    events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                 startFromHead=True)["events"]
    lines = [e["message"].rstrip("\n") for e in events]
    assert f"note {note}" in lines, f"deleted function's note line not readable: {lines!r}"
    assert any(ln.startswith("REPORT RequestId: ") for ln in lines), (
        f"deleted function's REPORT line not readable: {lines!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
