"""second-function-url-config-rejected-and-recorded-with-its-error."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-function-url-config-rejected-and-recorded-with-its-error"
GROUP = "management-events"
SERVICES = ["cloudtrail", "lambda"]

# Event history typically surfaces a management event within 5-15 minutes.
_TRAIL_BUDGET_S = 1200.0
_ROLE_BUDGET_S = 90.0


def _teardown(undo, *gone_codes):
    """Run ``undo``; return quietly only when AWS says the resource is already gone."""

    def _undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _refusal(call):
    """``(code, message)`` of the refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


_CONFLICT_HEAD = "Failed to create function url config for [functionArn = "
_CONFLICT_TAIL = "]. Error message:  FunctionUrlConfig exists for this Lambda function"


def _assert_conflict(where, got, fn_arn):
    """``got`` is the conflict: its exact code, and a message around the function's ARN."""
    code, message = got
    message = message or ""
    assert code == "ResourceConflictException", f"{where}: code {code!r}, message {message!r}"
    assert message.startswith(_CONFLICT_HEAD) and message.endswith(_CONFLICT_TAIL), (
        f"{where}: message {message!r}")
    named = message[len(_CONFLICT_HEAD):-len(_CONFLICT_TAIL)]
    assert named == fn_arn, f"{where}: message names {named!r}, not the function's own ARN"


def _bundle():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("main.py", "def handler(event, context):\n    return 'pong'\n")
    return raw.getvalue()


def _exec_role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-urldup-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _new_function(ctx, lam, role_arn):
    name = ctx.unique_name("sim2real-xsvc-urldup-fn-")[:64]
    stop = time.monotonic() + _ROLE_BUDGET_S
    wait = 1.0
    while True:
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="main.handler", Code={"ZipFile": _bundle()},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as err:
            # Lambda refuses a role IAM created moments ago until it becomes assumable.
            if err.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > stop:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return name


def _creates_for(ct, fn_name, since):
    """The CreateFunctionUrlConfig records since ``since`` whose request named ``fn_name``."""
    hits = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateFunctionUrlConfig"}],
        StartTime=since)
    for page in pages:
        for summary in page["Events"]:
            record = json.loads(summary["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("functionName") == fn_name:
                hits.append(record)
    return hits


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateFunctionUrlConfig on a function that already has one is refused, leaves the
    first configuration as it was, and event history records the refusal with its error code.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunctionUrlConfig.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html
    """
    iam, lam, ct = ctx.client("iam"), ctx.client("lambda"), ctx.client("cloudtrail")
    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    fn_name = _new_function(ctx, lam, _exec_role(ctx, iam))
    fn_arn = lam.get_function_configuration(FunctionName=fn_name)["FunctionArn"]

    first = lam.create_function_url_config(FunctionName=fn_name, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert first["AuthType"] == "AWS_IAM", f"first create answered AuthType {first['AuthType']!r}"

    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn_name, AuthType="AWS_IAM", InvokeMode="RESPONSE_STREAM"))
    _assert_conflict("second create", got, fn_arn)

    kept = lam.get_function_url_config(FunctionName=fn_name)
    assert (kept["FunctionUrl"], kept["InvokeMode"]) == (first["FunctionUrl"], "BUFFERED"), (
        f"the refused create changed the configuration: InvokeMode {kept['InvokeMode']!r}, "
        f"same URL {kept['FunctionUrl'] == first['FunctionUrl']}")

    deadline = time.monotonic() + min(_TRAIL_BUDGET_S, ctx.time_left() - 60)
    pause = 2.0
    while True:
        records = _creates_for(ct, fn_name, since)
        if len(records) >= 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"event history showed {len(records)} of 2 create records")
        # Back off: LookupEvents allows two requests a second per account and delivery takes minutes.
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)

    outcome = sorted(((r.get("errorCode"), r.get("errorMessage")) for r in records), key=repr)
    assert len(records) == 2, f"expected two create records, got {len(records)}: {outcome!r}"
    refused = [r for r in records if r.get("errorCode")]
    assert len(refused) == 1, f"refused create recorded as {outcome!r}"
    _assert_conflict("recorded refusal", (refused[0]["errorCode"], refused[0].get("errorMessage")),
                     fn_arn)
    assert refused[0]["requestParameters"].get("invokeMode") == "RESPONSE_STREAM", (
        f"refused create parameters: {refused[0]['requestParameters']!r}")
    accepted = [r for r in records if not r.get("errorCode")]
    assert len(accepted) == 1, f"accepted create recorded as {outcome!r}"
    elements = accepted[0].get("responseElements") or {}
    assert elements.get("functionUrl") == first["FunctionUrl"], (
        f"accepted create's responseElements keys {sorted(elements)!r} do not carry its URL")
    assert refused[0].get("responseElements") is None, (
        f"refused create carried responseElements {sorted(refused[0]['responseElements'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
