"""universal-lambda-invoke-request-response-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-lambda-invoke-request-response-rejected"
GROUP = "universal-target"
SERVICES = ["lambda", "scheduler"]

_UNIVERSAL_INVOKE = "arn:aws:scheduler:::aws-sdk:lambda:invoke"
_SCHEDULE_ARN = r"^arn:aws[a-z-]*:scheduler:[a-z0-9-]+:\d{12}:schedule/default/[0-9a-zA-Z_.-]+$"
_ROLE_ARN = r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@-]+$"
_FUNCTION_ARN = r"^arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:[a-zA-Z0-9_-]+$"
_HANDLER = "def handler(event, context):\n    return {}\n"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn, on_success):
    """``(code, message, http_status)`` of the refusal ``fn`` raises; a success is cleaned up and raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    on_success()
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _role(ctx, iam, prefix: str, principal: str, policy: dict) -> str:
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.match(_ROLE_ARN, arn), f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _delete_function(lam, name: str, budget_s: float) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {budget_s}s after its delete")
        time.sleep(2)


def _function(ctx, lam, logs, iam) -> str:
    name = ctx.unique_name("sim2real-behav-uinv-fn-")
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}:*"
    role = _role(ctx, iam, "sim2real-behav-uinv-fnrole-", "lambda.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                                     "logs:PutLogEvents"], "Resource": log_arn}],
    })
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip()
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role,
                Code={"ZipFile": code}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_function(lam, name, max(10.0, min(60.0, (ctx.time_left() or 900.0) - 20))))
    assert re.match(_FUNCTION_ARN, arn), f"CreateFunction returned an ARN of unexpected shape: {arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name,
        WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(min(120.0, (ctx.time_left() or 900.0) - 60) / 2))},
    )
    return arn


def _create_schedule(sch, name: str, target: dict) -> str:
    """CreateSchedule, retrying only while the new scheduler role is not yet assumable."""
    for attempt in range(10):
        try:
            return sch.create_schedule(
                Name=name, State="DISABLED", ScheduleExpression="at(2099-01-01T00:00:00)",
                FlexibleTimeWindow={"Mode": "OFF"}, Target=target,
                Description="sim2real disabled universal-target schedule",
            )["ScheduleArn"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "ValidationException" or "assume" not in msg
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A universal lambda:invoke target asking for RequestResponse is refused with a 400 naming
    InvocationType Event and no schedule is stored, while the same request with Event is accepted.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sch = ctx.client("scheduler")

    fn_arn = _function(ctx, lam, logs, iam)
    role_arn = _role(ctx, iam, "sim2real-behav-uinv-schrole-", "scheduler.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    })

    def target(invocation_type: str) -> dict:
        return {
            "Arn": _UNIVERSAL_INVOKE, "RoleArn": role_arn,
            "Input": json.dumps({"FunctionName": fn_arn, "InvocationType": invocation_type,
                                 "Payload": "{}"}),
        }

    control = ctx.unique_name("sim2real-behav-uinv-event-")
    control_arn = _create_schedule(sch, control, target("Event"))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=control),
                             "ResourceNotFoundException"))
    assert re.match(_SCHEDULE_ARN, control_arn), (
        f"CreateSchedule returned an ARN of unexpected shape: {control_arn!r}"
    )
    assert control_arn.endswith(f":schedule/default/{control}"), (
        f"the accepted schedule's ARN does not name it in the default group: {control_arn!r}"
    )
    stored = sch.get_schedule(Name=control)
    assert stored["State"] == "DISABLED", f"the accepted schedule reads State {stored['State']!r}"
    assert stored["Target"]["Arn"] == _UNIVERSAL_INVOKE, (
        f"the accepted schedule reads Target.Arn {stored['Target']['Arn']!r}"
    )
    assert json.loads(stored["Target"]["Input"]) == json.loads(target("Event")["Input"]), (
        f"the accepted schedule's Input did not round-trip: {stored['Target']['Input']!r}"
    )

    refused = ctx.unique_name("sim2real-behav-uinv-sync-")
    got = _refusal(
        lambda: sch.create_schedule(
            Name=refused, State="DISABLED", ScheduleExpression="at(2099-01-01T00:00:00)",
            FlexibleTimeWindow={"Mode": "OFF"}, Target=target("RequestResponse"),
            Description="sim2real disabled universal-target schedule",
        ),
        lambda: ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=refused),
                                         "ResourceNotFoundException")),
    )
    code, message, status = got
    assert (code, status) == ("ValidationException", 400), (
        f"a RequestResponse universal lambda:invoke target answered {got!r}"
    )
    assert (message.startswith("Invalid RequestJson provided.")
            and message.endswith("InvocationType parameter with value Event to invoke Lambda asynchronously.")
            and "Synchronous" in message), f"the refusal does not ask for InvocationType Event: {message!r}"

    absent = _refusal(lambda: sch.get_schedule(Name=refused), lambda: None)
    assert (absent[0], absent[2]) == ("ResourceNotFoundException", 404), (
        f"reading the refused schedule answered {absent!r}"
    )
    assert absent[1].startswith("Schedule ") and absent[1].endswith(" does not exist."), (
        f"reading the refused schedule answered a message off the not-found template: {absent[1]!r}"
    )

    sch.delete_schedule(Name=control)
    gone = _refusal(lambda: sch.get_schedule(Name=control), lambda: None)
    assert (gone[0], gone[2]) == ("ResourceNotFoundException", 404), (
        f"reading the deleted control schedule answered {gone!r}"
    )
    assert gone[1].startswith("Schedule ") and gone[1].endswith(" does not exist."), (
        f"reading the deleted control schedule answered a message off the not-found template: {gone[1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
