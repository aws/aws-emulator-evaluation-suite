"""cfn-lambda-function-logformat-lowercase-json-update-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-function-logformat-lowercase-json-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'n': event.get('n')}\n"
_SETTLE_S = 420.0


def _template(function_name: str, log_format: str) -> str:
    """Role and one function whose LoggingConfig.LogFormat is ``log_format``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
                    ],
                },
            },
            "Fmt": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "MemorySize": 128,
                    "Timeout": 10,
                    "LoggingConfig": {"LogFormat": log_format},
                },
            },
        },
    })


def _error(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _wait_stack(cfn, stack_id: str) -> str:
    deadline = time.monotonic() + _SETTLE_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_SETTLE_S:.0f}s")
        time.sleep(5)


def _wait_change_set(cfn, change_set_id: str) -> dict:
    deadline = time.monotonic() + 180.0
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 180s")
        time.sleep(3)


def _failure_rows(cfn, stack_id: str) -> list:
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows += [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                 for e in page["StackEvents"] if e["ResourceStatus"].endswith("FAILED")]
    return rows


def _validation_rows(cfn, change_set_id: str) -> list:
    """Sorted (logical id, validation name, status, failure mode, path) of the change set."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=change_set_id):
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationFailureMode"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
    return sorted(rows)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _wait_stack(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    end = _wait_stack(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}: {_failure_rows(cfn, stack_id)!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raises past budget."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _tail_lines(lam, function_name: str, n: int) -> list:
    """Invoke once with a log tail and return its non-empty lines."""
    for attempt in range(6):
        try:
            resp = lam.invoke(FunctionName=function_name, LogType="Tail",
                              Payload=json.dumps({"n": n}).encode())
            break
        except ClientError as exc:
            # A just-updated function can briefly refuse invokes while its update settles.
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    body = json.loads(resp["Payload"].read())
    assert body == {"n": n}, f"the function answered {body!r}, expected {{'n': {n}}}"
    assert "FunctionError" not in resp, f"the invoke reported {resp.get('FunctionError')!r}"
    text = base64.b64decode(resp["LogResult"]).decode()
    return [line for line in text.splitlines() if line.strip()]


def _json_types(lines: list) -> list:
    """The ``type`` of every tail line; raises naming a line that is not a JSON object."""
    types = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError as exc:
            raise AssertionError(f"tail line is not JSON: {line[:120]!r}") from exc
        assert isinstance(rec, dict), f"tail line decodes to {type(rec).__name__}: {line[:120]!r}"
        types.append(rec.get("type"))
    return types


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """LoggingConfig.LogFormat accepts only Text and JSON: an update to "json" fails change-set
    validation and invocations keep emitting text logs, while "JSON" switches them to JSON records.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-logfmt-fn-")
    stack_name = ctx.unique_name("sim2real-xsvc-logfmt-stk-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(fn_name, "Text"),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}, expected CREATE_COMPLETE: {_failure_rows(cfn, stack_id)!r}"
    )
    lines = _tail_lines(lam, fn_name, 1)
    assert lines and lines[0].startswith("START RequestId: "), (
        f"a Text-format invoke tail starts {lines[:1]!r}, expected a 'START RequestId: ' line"
    )

    # Break one thing: the enum value in the wrong case.
    bad = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-logfmt-bad-"),
        ChangeSetType="UPDATE", TemplateBody=_template(fn_name, "json"),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["Id"]
    cs = _wait_change_set(cfn, bad)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the lowercase-json change set reads {(cs['Status'], cs['ExecutionStatus'])!r}, "
        f"expected ('FAILED', 'UNAVAILABLE')"
    )
    rows = _validation_rows(cfn, bad)
    want_rows = [("Fmt", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  "/Resources/Fmt/Properties/LoggingConfig/LogFormat")]
    assert rows == want_rows, f"validation events {rows!r}, expected {want_rows!r}"
    got = _error(lambda: cfn.execute_change_set(ChangeSetName=bad))
    want = ("InvalidChangeSetStatus",
            f"ChangeSet [{bad}] cannot be executed in its current status of [FAILED]")
    assert got == want, f"executing the failed change set answered {got!r}, expected {want!r}"

    # The effect is absent: configuration and emitted logs stay Text.
    fmt = lam.get_function_configuration(FunctionName=fn_name)["LoggingConfig"]["LogFormat"]
    assert fmt == "Text", f"after the refused update LogFormat reads {fmt!r}, expected 'Text'"
    lines = _tail_lines(lam, fn_name, 2)
    assert lines and lines[0].startswith("START RequestId: "), (
        f"after the refused update the tail starts {lines[:1]!r}, expected Text-format logs"
    )

    # The legal neighbour: "JSON" updates the function and its logs become JSON records.
    good = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-logfmt-ok-"),
        ChangeSetType="UPDATE", TemplateBody=_template(fn_name, "JSON"),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["Id"]
    cs = _wait_change_set(cfn, good)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"the JSON change set ended {cs['Status']!r}: {_validation_rows(cfn, good)!r}"
    )
    cfn.execute_change_set(ChangeSetName=good)
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"executing the JSON change set ended {status!r}: {_failure_rows(cfn, stack_id)!r}"
    )
    fmt = lam.get_function_configuration(FunctionName=fn_name)["LoggingConfig"]["LogFormat"]
    assert fmt == "JSON", f"after the valid update LogFormat reads {fmt!r}, expected 'JSON'"
    types = _json_types(_tail_lines(lam, fn_name, 3))
    assert {"platform.start", "platform.report"} <= set(types), (
        f"JSON-format tail record types {types!r} lack platform.start and platform.report"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
