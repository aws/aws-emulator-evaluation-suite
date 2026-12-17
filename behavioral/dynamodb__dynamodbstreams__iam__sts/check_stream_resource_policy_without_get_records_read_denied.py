"""stream-resource-policy-without-get-records-read-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-resource-policy-without-get-records-read-denied"
GROUP = "stream-resource-policy"
SERVICES = ["dynamodb", "dynamodbstreams", "iam", "sts"]

LABEL = [{"Key": "sim2real", "Value": "stream-rbp-get-records-denied"}]
STREAM_READS = ["dynamodb:DescribeStream", "dynamodb:GetShardIterator", "dynamodb:GetRecords"]
NO_RECORDS = ["dynamodb:DescribeStream", "dynamodb:GetShardIterator"]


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


def _iterators(streams, stream_arn: str) -> list:
    """A TRIM_HORIZON iterator for each shard the stream lists."""
    shards = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]["Shards"]
    assert shards, "the stream lists no shards"
    return [streams.get_shard_iterator(StreamArn=stream_arn, ShardId=sh["ShardId"],
                                       ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
            for sh in shards]


def _new_images(streams, stream_arn: str) -> list:
    """The NewImage of every record in the first three pages of each shard."""
    images = []
    for it in _iterators(streams, stream_arn):
        for _ in range(3):  # an open shard can answer an empty page before its records
            if not it:
                break
            page = streams.get_records(ShardIterator=it, Limit=100)
            images.extend(r["dynamodb"].get("NewImage") for r in page["Records"])
            it = page.get("NextShardIterator")
    return images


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


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A stream policy granting a role DescribeStream and GetShardIterator but not GetRecords lets
    it open a shard iterator yet refuses the read; a twin stream whose policy adds GetRecords serves it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-examples.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partial = _stream_table(ctx, ddb, ctx.unique_name("sim2real-xsvc-srbp-gr-"))
    full = _stream_table(ctx, ddb, ctx.unique_name("sim2real-xsvc-srbp-gr-"))
    item = {"id": {"S": "crate-3"}, "count": {"N": "9"}}
    for desc in (partial, full):
        ddb.put_item(TableName=desc["TableName"], Item=item)

    role = ctx.unique_name("sim2real-xsvc-srbp-gr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))

    streams = {"partial": (partial["LatestStreamArn"], NO_RECORDS),
               "full": (full["LatestStreamArn"], STREAM_READS)}
    for arn, actions in streams.values():
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": role_arn}, "Action": actions,
            "Resource": arn}]}
        ctx.on_cleanup(lambda a=arn: _drop_stream_policy(ddb, a))
        put = _once_valid(lambda a=arn, d=doc: ddb.put_resource_policy(
            ResourceArn=a, Policy=json.dumps(d)), _remaining(ctx, 90.0))
        assert _served_revision(ddb, arn, _remaining(ctx, 60.0)) == put["RevisionId"], (
            "GetResourcePolicy serves a revision other than the one the put returned")

    session = _once_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="iterator-only"),
        _remaining(ctx, 120.0), "AssumeRole on the new role")
    keys = session["Credentials"]
    reader = ctx.client("dynamodbstreams", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"]})
    partial_arn, full_arn = streams["partial"][0], streams["full"][0]
    names = {partial_arn: "<stream>", session["AssumedRoleUser"]["Arn"]: "<session>"}

    for arn in (partial_arn, full_arn):
        _once_allowed(lambda a=arn: reader.describe_stream(StreamArn=a),
                      _remaining(ctx, 240.0), "DescribeStream on a policied stream")
    got = _new_images(reader, full_arn)
    assert got == [item], f"GetRecords on the fully granted twin returned images {got!r}"

    iterator = _iterators(reader, partial_arn)[0]
    assert iterator, "GetShardIterator on the stream granting it returned no iterator"
    code, msg = _denial(lambda: reader.get_records(ShardIterator=iterator, Limit=100))
    msg = _scrub(msg, names)
    want = ("User: <session> is not authorized to perform: dynamodb:GetRecords on resource: "
            "<stream> because no identity-based policy allows the dynamodb:GetRecords action")
    assert (code, msg) == ("AccessDeniedException", want), (
        f"GetRecords on the stream whose policy omits it gave {code} {msg!r}; "
        f"expected AccessDeniedException {want!r}")

    owner = ctx.client("dynamodbstreams")
    held = _new_images(owner, partial_arn)
    assert held == [item], (
        f"the stream the role could not read holds images {held!r}, expected the written item")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
