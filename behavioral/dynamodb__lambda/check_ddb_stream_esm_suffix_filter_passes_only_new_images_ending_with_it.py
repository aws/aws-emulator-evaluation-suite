"""ddb-stream-esm-suffix-filter-passes-only-new-images-ending-with-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-stream-esm-suffix-filter-passes-only-new-images-ending-with-it"
GROUP = "event-filtering"
SERVICES = ["dynamodb", "lambda"]

_LEDGER_WRITER = """\
import os
import boto3

_ddb = boto3.client("dynamodb")


def handler(event, context):
    for rec in event["Records"]:
        item_id = rec["dynamodb"]["Keys"]["id"]["S"]
        _ddb.put_item(
            TableName=os.environ["LEDGER"],
            Item={"seen": {"S": rec["eventName"] + "/" + item_id}},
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


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, shortened to what the runner still allows minus a margin for the asserts."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 20.0))


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _table(ctx, ddb, key: str, stream: bool) -> dict:
    name = ctx.unique_name("sim2real-xsvc-sfx-")[:200]
    spec = {"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"} if stream else {
        "StreamEnabled": False}
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
        KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
        StreamSpecification=spec, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop(n=name) -> None:
        ddb.delete_table(TableName=n)
        ddb.get_waiter("table_not_exists").wait(
            TableName=n, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


def _role(ctx, stream_arn: str, ledger_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sfx-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": stream_arn,
         "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator",
                    "dynamodb:ListStreams"]},
        {"Effect": "Allow", "Resource": ledger_arn, "Action": "dynamodb:PutItem"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-ledger", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-ledger"), "NoSuchEntity"))
    return arn


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        member = zipfile.ZipInfo("ledger.py", date_time=(2024, 1, 1, 0, 0, 0))
        member.external_attr = 0o644 << 16
        zf.writestr(member, source)
    return buf.getvalue()


def _function(ctx, lam, role_arn: str, ledger: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-sfx-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="ledger.handler", Role=role_arn,
                Code={"ZipFile": _package(_LEDGER_WRITER)}, Timeout=15, MemorySize=128,
                Environment={"Variables": {"LEDGER": ledger}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role can be refused until Lambda is able to assume it.
            if _err(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _remove_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping, then poll its read until it answers not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _err(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if _err(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the mapping was still readable after its delete")
        time.sleep(2)


def _ledger(ddb, table: str) -> list[str]:
    seen = []
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        seen.extend(item["seen"]["S"] for item in page["Items"])
    return seen


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DynamoDB stream mapping filter using suffix on a NewImage string passes only records whose
    new value ends with it, the bare suffix included, case-exact; a modify that adds the suffix
    passes, and a remove, which has no new image, does not.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-ddb-filtering.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")

    source = _table(ctx, ddb, "id", stream=True)
    ledger = _table(ctx, ddb, "seen", stream=False)
    role_arn = _role(ctx, source["LatestStreamArn"], ledger["TableArn"])
    fn = _function(ctx, lam, role_arn, ledger["TableName"])

    pattern = {"dynamodb": {"NewImage": {"file": {"S": [{"suffix": ".csv"}]}}}}
    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=source["LatestStreamArn"], FunctionName=fn,
                StartingPosition="TRIM_HORIZON", BatchSize=10, Enabled=True,
                FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # The role's stream grants may not have propagated to Lambda yet.
            if _err(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda u=uuid: _remove_mapping(ctx, lam, u))
    deadline = time.monotonic() + _budget_s(ctx, 150.0)
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the stream mapping stayed {state!r}, never Enabled")
        time.sleep(2)

    table = source["TableName"]
    files = {"plain": "report.csv", "bare": ".csv", "dotted": "a.b.csv",
             "upper": "report.CSV", "trailing": "report.csv.bak", "undotted": "reportcsv"}
    for item_id, value in files.items():
        ddb.put_item(TableName=table, Item={"id": {"S": item_id}, "file": {"S": value}})
    ddb.put_item(TableName=table, Item={"id": {"S": "nofile"}, "name": {"S": "report.csv"}})
    ddb.update_item(TableName=table, Key={"id": {"S": "upper"}},
                    UpdateExpression="SET #f = :v", ExpressionAttributeNames={"#f": "file"},
                    ExpressionAttributeValues={":v": {"S": "final.csv"}})
    ddb.delete_item(TableName=table, Key={"id": {"S": "plain"}})

    expected = {"INSERT/plain", "INSERT/bare", "INSERT/dotted", "MODIFY/upper"}
    started = time.monotonic()
    deadline = started + _budget_s(ctx, 150.0)
    while True:
        if expected <= set(_ledger(ddb, ledger["TableName"])):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the function recorded {sorted(_ledger(ddb, ledger['TableName']))!r}; "
                f"expected at least {sorted(expected)!r}"
            )
        time.sleep(2)
    window = max(10.0, 3 * (time.monotonic() - started))
    hold_until = time.monotonic() + _budget_s(ctx, window)
    while time.monotonic() < hold_until:
        if not set(_ledger(ddb, ledger["TableName"])) <= expected:
            break
        time.sleep(2)
    seen = sorted(_ledger(ddb, ledger["TableName"]))
    assert seen == sorted(expected), (
        f"the function recorded {seen!r}; the suffix filter should pass exactly {sorted(expected)!r}"
    )

    _remove_mapping(ctx, lam, uuid)
    try:
        lam.get_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        err = (_err(exc), exc.response["Error"]["Message"])
    else:
        raise AssertionError("the deleted stream mapping is still readable")
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert err == want, f"reading the deleted mapping answered {err!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
