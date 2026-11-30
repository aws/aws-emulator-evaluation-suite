"""system-log-level-outside-debug-info-warn-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "system-log-level-outside-debug-info-warn-rejected"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_SOURCE = """
def handler(event, context):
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _lambda_role(ctx) -> str:
    """A role Lambda may assume, holding only the managed basic execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sll-")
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


def _system_level(lam, fn: str):
    return lam.get_function_configuration(FunctionName=fn)["LoggingConfig"].get("SystemLogLevel")


def _platform_types(logs, group: str, request_id: str) -> set:
    """The ``type`` of every JSON platform record in ``group`` that names ``request_id``."""
    types = set()
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{request_id}"')
        for page in pages:
            for ev in page["events"]:
                rec = json.loads(ev["message"])
                if rec.get("record", {}).get("requestId") == request_id:
                    types.add(rec["type"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return types


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """SystemLogLevel takes only DEBUG, INFO or WARN: ERROR is refused and leaves the default INFO,
    under which a JSON-format function delivers platform.start and platform.report but no
    DEBUG-level platform.runtimeDone; the neighbouring WARN is accepted.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-sll-")
    group = f"/aws/lambda/{fn}"

    role_arn = _lambda_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    # A new role is not assumable at once; Lambda refuses it until IAM has propagated.
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _zip(_SOURCE)},
                                Timeout=30, MemorySize=128, Tags={"sim2real": CHECK},
                                LoggingConfig={"LogFormat": "JSON"})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    wait = {"Delay": 2, "MaxAttempts": 60}
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig=wait)

    level = _system_level(lam, fn)
    assert level == "INFO", f"SystemLogLevel left unset reads back {level!r}, expected 'INFO'"

    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, LoggingConfig={"LogFormat": "JSON", "SystemLogLevel": "ERROR"}))
    expected = ("ValidationException",
                "1 validation error detected: Value 'ERROR' at 'loggingConfig.systemLogLevel' "
                "failed to satisfy constraint: Member must satisfy enum value set: [WARN, INFO, DEBUG]")
    assert got == expected, f"SystemLogLevel ERROR answered {got!r}, expected {expected!r}"
    level = _system_level(lam, fn)
    assert level == "INFO", f"after the refused update SystemLogLevel is {level!r}, expected 'INFO'"

    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the invocation failed: {body!r}"
    request_id = body["request"]

    deadline = time.monotonic() + 120
    types = _platform_types(logs, group, request_id)
    while "platform.report" not in types:
        assert time.monotonic() < deadline, f"platform records for the request after 120s: {sorted(types)!r}"
        time.sleep(3)
        types = _platform_types(logs, group, request_id)
    assert {"platform.start", "platform.report"} <= types, (
        f"INFO-level platform records for the request: {sorted(types)!r}")
    assert "platform.runtimeDone" not in types, (
        f"a DEBUG-level platform.runtimeDone was delivered at INFO: {sorted(types)!r}")

    lam.update_function_configuration(
        FunctionName=fn, LoggingConfig={"LogFormat": "JSON", "SystemLogLevel": "WARN"})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig=wait)
    level = _system_level(lam, fn)
    assert level == "WARN", f"after setting WARN SystemLogLevel reads back {level!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
