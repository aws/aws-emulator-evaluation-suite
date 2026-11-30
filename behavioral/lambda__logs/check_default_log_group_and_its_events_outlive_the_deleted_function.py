"""default-log-group-and-its-events-outlive-the-deleted-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-log-group-and-its-events-outlive-the-deleted-function"
GROUP = "default-log-group"
SERVICES = ["lambda", "logs"]

_HANDLER = """
def handler(event, context):
    print("marker " + event["token"])
    return {"group": context.log_group_name}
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _marker_lines(logs, group: str, token: str) -> list[str]:
    """Messages in ``group`` that carry ``token``, across every page."""
    found: list[str] = []
    for page in logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, filterPattern=f'"{token}"'
    ):
        found.extend(e["message"] for e in page["events"])
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function created without a logging configuration logs to /aws/lambda/<name>, and that
    group with its events stays readable after the function itself is deleted and unusable.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-dg-")
    role = ctx.unique_name("sim2real-xsvc-dg-role-")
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
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=15, Tags={"sim2real": CHECK},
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

    config = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert config.get("LogGroup") == group, (
        f"default LoggingConfig.LogGroup is {config.get('LogGroup')!r}, expected {group!r}"
    )
    assert config.get("LogFormat") == "Text", f"default LogFormat is {config.get('LogFormat')!r}"

    token = ctx.unique_name("mark-")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"token": token}).encode())
    assert "FunctionError" not in resp, f"handler failed: {resp['Payload'].read()!r}"
    seen_group = json.loads(resp["Payload"].read())["group"]
    assert seen_group == group, f"the runtime reported log group {seen_group!r}, expected {group!r}"

    deadline = time.monotonic() + 120
    while True:
        try:
            lines = _marker_lines(logs, group, token)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            lines = []
        if lines:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the handler's marker line never reached {group!r} in 120s")
        time.sleep(3)
    assert lines == [f"marker {token}\n"], f"marker lines in the default group were {lines!r}"

    lam.delete_function(FunctionName=fn)
    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    got = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"GetFunction after delete answered {got!r}"
    )
    got = _refusal(lambda: lam.invoke(FunctionName=fn, Payload=b"{}"))
    # Invoke resolves the unqualified name to $LATEST before it reports the miss.
    assert got == ("ResourceNotFoundException", f"Function not found: {arn}:$LATEST"), (
        f"Invoke after delete answered {got!r}"
    )

    groups = [g["logGroupName"]
              for page in logs.get_paginator("describe_log_groups").paginate(
                  logGroupNamePrefix=group)
              for g in page["logGroups"]]
    assert group in groups, f"the default log group was removed with its function: {groups!r}"
    kept = _marker_lines(logs, group, token)
    assert kept == [f"marker {token}\n"], (
        f"after the function's delete its group holds marker lines {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
