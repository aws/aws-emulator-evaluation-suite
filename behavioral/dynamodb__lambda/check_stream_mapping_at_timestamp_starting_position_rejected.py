"""stream-mapping-at-timestamp-starting-position-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-mapping-at-timestamp-starting-position-rejected"
GROUP = "negative-boundary"
SERVICES = ["dynamodb", "lambda"]

_POLICY_NAME = "stream-reader"
_TAGS = {"sim2real": "stream-mapping-at-timestamp"}
_HANDLER = "def handler(event, context):\n    return len(event.get('Records', []))\n"


def _remaining(ctx, cap_s: float) -> float:
    """cap_s, or less when the runner has less time left than that."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error fn raises; a success is an AssertionError naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _once_role_usable(fn, budget_s: float, what: str):
    """fn() repeated while a new role propagates to Lambda: up to 10 tries with backoff."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise AssertionError(f"{what} still refused after {budget_s:.0f}s: {exc}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{what} never went through")


def _mappings(lam, function: str, stream_arn: str) -> list[dict]:
    pages = lam.get_paginator("list_event_source_mappings").paginate(
        FunctionName=function, EventSourceArn=stream_arn)
    return [m for page in pages for m in page["EventSourceMappings"]]


def _delete_mapping(lam, uuid: str, budget_s: float) -> None:
    """Delete one mapping and wait until Lambda no longer reports it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the mapping was still reported {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _delete_function(lam, name: str) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_role(iam, role: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DynamoDB stream mapping asking for StartingPosition AT_TIMESTAMP is refused and creates
    nothing, while the identical request at TRIM_HORIZON maps the same stream to the same function.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-dynamodb-eventsourcemapping.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    table = ctx.unique_name("sim2real-xsvc-atts-")
    function = ctx.unique_name("sim2real-xsvc-atts-fn-")
    role = ctx.unique_name("sim2real-xsvc-atts-role-")

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = ddb.describe_table(TableName=table)["Table"]["LatestStreamArn"]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": stream_arn,
         "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator"]},
        {"Effect": "Allow", "Resource": "*", "Action": "dynamodb:ListStreams"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    _once_role_usable(lambda: lam.create_function(
        FunctionName=function, Runtime="python3.12", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags=_TAGS),
        _remaining(ctx, 120.0), "CreateFunction with the new role")
    ctx.on_cleanup(lambda: _delete_function(lam, function))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    request = {"FunctionName": function, "EventSourceArn": stream_arn, "BatchSize": 10,
               "Enabled": False}
    control = _once_role_usable(
        lambda: lam.create_event_source_mapping(StartingPosition="TRIM_HORIZON", **request),
        _remaining(ctx, 150.0), "the TRIM_HORIZON mapping")
    ctx.on_cleanup(lambda u=control["UUID"]: _delete_mapping(lam, u, 120.0))
    assert control["StartingPosition"] == "TRIM_HORIZON", (
        f"the control mapping reports StartingPosition {control.get('StartingPosition')!r}")
    _delete_mapping(lam, control["UUID"], _remaining(ctx, 120.0))
    assert _mappings(lam, function, stream_arn) == [], (
        "the deleted control mapping is still listed for the function and stream")

    stamp = datetime.now(timezone.utc).replace(microsecond=0)
    code, message = _refused(lambda: lam.create_event_source_mapping(
        StartingPosition="AT_TIMESTAMP", StartingPositionTimestamp=stamp, **request))
    leaked = _mappings(lam, function, stream_arn)
    for m in leaked:
        ctx.on_cleanup(lambda u=m["UUID"]: _delete_mapping(lam, u, 120.0))
    assert code == "InvalidParameterValueException" and (
            message.replace(stream_arn, "<stream>")
            == "Unsupported starting position for arn type: <stream>"), (
        f"the AT_TIMESTAMP mapping gave {code} {message.replace(stream_arn, '<stream>')!r}, expected "
        "InvalidParameterValueException naming an unsupported starting position for the stream")
    assert leaked == [], f"the refused request left {len(leaked)} mapping(s) on the stream"

    again = lam.create_event_source_mapping(StartingPosition="TRIM_HORIZON", **request)
    ctx.on_cleanup(lambda u=again["UUID"]: _delete_mapping(lam, u, 120.0))
    listed = _mappings(lam, function, stream_arn)
    assert [(m["UUID"], m["StartingPosition"]) for m in listed] == [(again["UUID"], "TRIM_HORIZON")], (
        f"after the refusal the stream lists {[(m.get('StartingPosition')) for m in listed]!r}, "
        "expected exactly the new TRIM_HORIZON mapping")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
