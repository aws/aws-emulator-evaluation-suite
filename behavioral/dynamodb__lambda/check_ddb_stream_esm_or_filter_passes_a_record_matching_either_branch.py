"""ddb-stream-esm-or-filter-passes-a-record-matching-either-branch."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-stream-esm-or-filter-passes-a-record-matching-either-branch"
GROUP = "event-filtering"
SERVICES = ["dynamodb", "lambda"]

_RECORDER = """\
import os
import boto3

_client = boto3.client("dynamodb")


def handler(event, context):
    for rec in event["Records"]:
        sku = rec["dynamodb"]["Keys"]["sku"]["S"]
        _client.put_item(
            TableName=os.environ["SEEN_TABLE"],
            Item={"entry": {"S": sku + ":" + rec["eventName"]}},
        )
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _allowance(ctx, cap_s: float) -> float:
    """A wait of at most ``cap_s`` that still leaves the runner's budget room for the asserts."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _code_of(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _make_table(ctx, ddb, hash_key: str, *, with_stream: bool) -> dict:
    name = ctx.unique_name("sim2real-xsvc-or-")[:200]
    stream = {"StreamEnabled": with_stream}
    if with_stream:
        stream["StreamViewType"] = "NEW_AND_OLD_IMAGES"
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", StreamSpecification=stream,
        AttributeDefinitions=[{"AttributeName": hash_key, "AttributeType": "S"}],
        KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def gone(n=name) -> None:
        ddb.delete_table(TableName=n)
        ddb.get_waiter("table_not_exists").wait(
            TableName=n, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_teardown(gone, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


def _execution_role(ctx, stream_arn: str, seen_arn: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-or-")[:64]
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": stream_arn,
         "Action": ["dynamodb:GetRecords", "dynamodb:GetShardIterator",
                    "dynamodb:DescribeStream", "dynamodb:ListStreams"]},
        {"Effect": "Allow", "Resource": seen_arn, "Action": "dynamodb:PutItem"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="read-stream", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-stream"), "NoSuchEntity"))
    return arn


def _zip(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("recorder.py", date_time=(2024, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        archive.writestr(info, source)
    return out.getvalue()


def _deploy(ctx, lam, role_arn: str, seen_table: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-or-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="recorder.handler",
                Role=role_arn, Code={"ZipFile": _zip(_RECORDER)}, Timeout=15, MemorySize=128,
                Environment={"Variables": {"SEEN_TABLE": seen_table}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet; that clears once IAM propagates.
            if _code_of(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _drop_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait for its read to answer not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _code_of(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _allowance(ctx, 120.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if _code_of(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the mapping could still be read after it was deleted")
        time.sleep(2)


def _entries(ddb, table: str) -> set[str]:
    found = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        found.update(item["entry"]["S"] for item in page["Items"])
    return found


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DynamoDB stream mapping filter whose $or joins an eventName branch and a NewImage branch
    passes every record either branch matches, each branch alone sufficing, and drops records
    that match neither, a differently cased value included.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-ddb-filtering.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")

    products = _make_table(ctx, ddb, "sku", with_stream=True)
    seen = _make_table(ctx, ddb, "entry", with_stream=False)
    role_arn = _execution_role(ctx, products["LatestStreamArn"], seen["TableArn"])
    fn = _deploy(ctx, lam, role_arn, seen["TableName"])

    pattern = {"$or": [
        {"eventName": ["REMOVE"]},
        {"dynamodb": {"NewImage": {"tier": {"S": ["gold"]}}}},
    ]}
    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=products["LatestStreamArn"], FunctionName=fn, Enabled=True,
                StartingPosition="TRIM_HORIZON", BatchSize=10,
                FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # Until the role's stream permissions propagate, Lambda refuses the mapping.
            if _code_of(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda u=uuid: _drop_mapping(ctx, lam, u))
    deadline = time.monotonic() + _allowance(ctx, 150.0)
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the mapping remained {state!r} instead of Enabled")
        time.sleep(2)

    stored = json.loads(lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"][0]
                        ["Pattern"])
    assert stored == pattern, f"the mapping holds pattern {stored!r}, not {pattern!r}"

    table = products["TableName"]

    def put(sku: str, **attrs: str) -> None:
        item = {"sku": {"S": sku}, **{k: {"S": v} for k, v in attrs.items()}}
        ddb.put_item(TableName=table, Item=item)

    def set_tier(sku: str, tier: str) -> None:
        ddb.update_item(TableName=table, Key={"sku": {"S": sku}}, UpdateExpression="SET tier = :t",
                        ExpressionAttributeValues={":t": {"S": tier}})

    put("ruby", tier="gold")
    put("opal", tier="silver")
    put("jade", tier="Gold")
    put("onyx", colour="black")
    set_tier("opal", "gold")
    set_tier("ruby", "platinum")
    ddb.delete_item(TableName=table, Key={"sku": {"S": "jade"}})

    expected = {"ruby:INSERT", "opal:MODIFY", "jade:REMOVE"}
    started = time.monotonic()
    deadline = started + _allowance(ctx, 150.0)
    while True:
        if expected <= _entries(ddb, seen["TableName"]):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the function recorded {sorted(_entries(ddb, seen['TableName']))!r}; "
                f"each of {sorted(expected)!r} should have passed one branch"
            )
        time.sleep(2)
    window = max(10.0, 3 * (time.monotonic() - started))
    hold_until = time.monotonic() + _allowance(ctx, window)
    while time.monotonic() < hold_until:
        if not _entries(ddb, seen["TableName"]) <= expected:
            break
        time.sleep(2)
    recorded = _entries(ddb, seen["TableName"])
    assert recorded == expected, (
        f"the function recorded {sorted(recorded)!r}; the $or filter should pass exactly "
        f"{sorted(expected)!r}"
    )

    _drop_mapping(ctx, lam, uuid)
    try:
        lam.update_event_source_mapping(UUID=uuid, BatchSize=5)
    except ClientError as exc:
        got = (_code_of(exc), exc.response["Error"]["Message"])
    else:
        raise AssertionError("updating the deleted mapping succeeded")
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got == want, f"updating the deleted mapping answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
