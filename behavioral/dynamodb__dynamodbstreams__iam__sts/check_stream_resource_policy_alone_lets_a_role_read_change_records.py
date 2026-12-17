"""stream-resource-policy-alone-lets-a-role-read-change-records."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-resource-policy-alone-lets-a-role-read-change-records"
GROUP = "stream-resource-policy"
SERVICES = ["dynamodb", "dynamodbstreams", "iam", "sts"]

LABEL = [{"Key": "sim2real", "Value": "stream-rbp-grants-reads"}]
STREAM_READS = ["dynamodb:DescribeStream", "dynamodb:GetShardIterator", "dynamodb:GetRecords"]


def _remaining(ctx, cap_s: float) -> float:
    """cap_s, or less when the runner has less time left (keeping a margin)."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _swallow_gone(undo, *gone_codes: str):
    """A teardown calling undo(); only the given not-found codes mean already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _do


def _denial(call) -> tuple[str, str]:
    """(code, message) of the error call() raises; succeeding is an assertion failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected an access denial, but the call returned {out!r}")


def _scrub(text: str, names: dict) -> str:
    """text with each run-specific name swapped for its placeholder, in insertion order."""
    for value, mark in names.items():
        text = text.replace(value, mark)
    return text


def _once_allowed(call, budget_s: float, label: str):
    """call() retried through AccessDenied while a new grant propagates (10 tries at most)."""
    stop = time.monotonic() + budget_s
    wait = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException") or attempt == 9:
                raise
            if time.monotonic() + wait > stop:
                raise AssertionError(f"{label} was still denied ({code}) after {budget_s:.0f}s")
        time.sleep(wait)
        wait = min(wait * 2, 30.0)
    raise AssertionError(f"{label} never became allowed")


def _once_valid(call, budget_s: float):
    """call() retried while IAM does not yet resolve a just-created role named as principal."""
    stop = time.monotonic() + budget_s
    wait = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            if time.monotonic() + wait > stop:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError("PutResourcePolicy never accepted the new role as principal")


def _served_revision(ddb, arn: str, budget_s: float) -> str:
    """The RevisionId GetResourcePolicy serves once the policy put has applied."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return ddb.get_resource_policy(ResourceArn=arn)["RevisionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PolicyNotFoundException":
                raise
        if time.monotonic() > stop:
            raise AssertionError(f"the stream policy was not served within {budget_s:.0f}s")
        time.sleep(2.0)


def _drop_table(ddb, name: str) -> None:
    """Delete the table, waiting out a policy change still pending on its stream."""
    wait = 2.0
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _drop_stream_policy(ddb, arn: str) -> None:
    """Remove the stream's policy; a put moments earlier holds the resource in use briefly."""
    wait = 2.0
    for attempt in range(8):
        try:
            ddb.delete_resource_policy(ResourceArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("PolicyNotFoundException", "ResourceNotFoundException"):
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 10.0)


def _drop_role(iam, name: str) -> None:
    _swallow_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _change_records(streams, stream_arn: str) -> list:
    """Every record currently readable from the stream, walking each shard from its start."""
    shards = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]["Shards"]
    found = []
    for shard in shards:
        it = streams.get_shard_iterator(StreamArn=stream_arn, ShardId=shard["ShardId"],
                                        ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for _ in range(3):  # an open shard can answer an empty page before its records
            if not it:
                break
            page = streams.get_records(ShardIterator=it, Limit=100)
            found.extend(page["Records"])
            it = page.get("NextShardIterator")
    return found


def _stream_table(ctx, ddb, name: str) -> dict:
    """A NEW_IMAGE-streamed on-demand table, deleted at cleanup; returns its description."""
    desc = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=LABEL,
    )["TableDescription"]
    ctx.on_cleanup(lambda: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return desc


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A resource policy on a stream ARN alone lets a role with no identity policy read that
    stream's change records, while a sibling stream without one and the parent table stay denied.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-examples.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    granted = _stream_table(ctx, ddb, ctx.unique_name("sim2real-xsvc-srbp-"))
    sibling = _stream_table(ctx, ddb, ctx.unique_name("sim2real-xsvc-srbp-"))
    table_arn, stream_arn = granted["TableArn"], granted["LatestStreamArn"]
    other_stream = sibling["LatestStreamArn"]
    for desc in (granted, sibling):
        ddb.put_item(TableName=desc["TableName"],
                     Item={"id": {"S": "parcel-7"}, "weight": {"N": "42"}})

    role = ctx.unique_name("sim2real-xsvc-srbp-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))

    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "ReaderRole", "Effect": "Allow", "Principal": {"AWS": role_arn},
        "Action": STREAM_READS, "Resource": stream_arn}]}
    ctx.on_cleanup(lambda: _drop_stream_policy(ddb, stream_arn))
    put = _once_valid(lambda: ddb.put_resource_policy(ResourceArn=stream_arn,
                                                      Policy=json.dumps(policy)),
                      _remaining(ctx, 90.0))
    served = _served_revision(ddb, stream_arn, _remaining(ctx, 60.0))
    assert served == put["RevisionId"], (
        "GetResourcePolicy on the stream serves a revision other than the one the put returned")

    session = _once_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="stream-reader"),
        _remaining(ctx, 120.0), "AssumeRole on the new reader role")
    keys = session["Credentials"]
    creds = {"aws_access_key_id": keys["AccessKeyId"],
             "aws_secret_access_key": keys["SecretAccessKey"],
             "aws_session_token": keys["SessionToken"]}
    reader_streams = ctx.client("dynamodbstreams", creds=creds)
    reader_ddb = ctx.client("dynamodb", creds=creds)
    names = {stream_arn: "<stream>", other_stream: "<sibling-stream>", table_arn: "<table>",
             session["AssumedRoleUser"]["Arn"]: "<session>"}

    _once_allowed(lambda: reader_streams.describe_stream(StreamArn=stream_arn),
                  _remaining(ctx, 240.0), "DescribeStream on the policied stream")
    records = _change_records(reader_streams, stream_arn)
    images = [r["dynamodb"].get("NewImage") for r in records]
    assert images == [{"id": {"S": "parcel-7"}, "weight": {"N": "42"}}], (
        f"the role read new images {images!r} from the stream; expected the one written item")
    assert [r["eventName"] for r in records] == ["INSERT"], (
        f"stream event names were {[r['eventName'] for r in records]!r}, expected ['INSERT']")

    code, msg = _denial(lambda: reader_streams.describe_stream(StreamArn=other_stream))
    msg = _scrub(msg, names)
    want = ("User: <session> is not authorized to perform: dynamodb:DescribeStream on resource: "
            "<sibling-stream> because no identity-based policy allows the "
            "dynamodb:DescribeStream action")
    assert (code, msg) == ("AccessDeniedException", want), (
        f"DescribeStream on the stream with no policy gave {code} {msg!r}; "
        f"expected AccessDeniedException {want!r}")

    code, msg = _denial(lambda: reader_ddb.get_item(
        TableName=granted["TableName"], Key={"id": {"S": "parcel-7"}}, ConsistentRead=True))
    msg = _scrub(msg, names)
    want = ("User: <session> is not authorized to perform: dynamodb:GetItem on resource: "
            "<table> because no identity-based policy allows the dynamodb:GetItem action")
    assert (code, msg) == ("AccessDeniedException", want), (
        f"GetItem on the parent table as the role gave {code} {msg!r}; a stream policy must not "
        f"reach the table, expected AccessDeniedException {want!r}")

    held = json.loads(ddb.get_resource_policy(ResourceArn=stream_arn)["Policy"])["Statement"][0]
    assert sorted(held["Action"]) == sorted(STREAM_READS), (
        f"the stream policy serves actions {held['Action']!r}, expected {STREAM_READS!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
