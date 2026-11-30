"""put-destination-rejected-until-role-may-put-records."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-destination-rejected-until-role-may-put-records"
GROUP = "destination-validation"
SERVICES = ["kinesis", "logs"]

HEALTH_CHECK = "CWL CONTROL MESSAGE: Checking health of destination Kinesis stream."
_UNDELIVERABLE = (
    "Could not deliver test message to specified destination. Check if the destination is valid."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_stream(kinesis, name: str, *, gone: bool) -> None:
    """Poll the stream until it is ACTIVE, or until it no longer exists."""
    deadline = time.monotonic() + 180
    while True:
        try:
            status = kinesis.describe_stream_summary(StreamName=name)[
                "StreamDescriptionSummary"]["StreamStatus"]
        except ClientError as exc:
            if gone and exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not gone and status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name} still {status!r} after 180 s")
        time.sleep(3)


def _trim_horizon(kinesis, name: str) -> str:
    """A TRIM_HORIZON iterator on the stream's one shard, polled while the new stream propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            shard = kinesis.list_shards(StreamName=name)["Shards"][0]["ShardId"]
            return kinesis.get_shard_iterator(StreamName=name, ShardId=shard,
                                              ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 10.0)


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name)
    _wait_stream(kinesis, name, gone=True)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _named(logs, prefix: str, name: str) -> list:
    pages = logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=prefix)
    return [d for page in pages for d in page["destinations"] if d["destinationName"] == name]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutDestination is refused while its role cannot write to the Kinesis stream and creates
    nothing; once the role may PutRecord the identical call succeeds and its gzip health-check
    control record is readable from the stream.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-cwld-")
    stream = ctx.unique_name("sim2real-xsvc-cwld-")
    destination = ctx.unique_name("sim2real-xsvc-cwld-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    _wait_stream(kinesis, stream, gone=False)
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    def put():
        return logs.put_destination(destinationName=destination, targetArn=stream_arn,
                                    roleArn=role_arn, tags={"sim2real": CHECK})

    # The role trusts CloudWatch Logs but grants nothing on the stream: the test write fails.
    got = _refusal(put)
    assert got == ("InvalidParameterException", _UNDELIVERABLE), (
        f"PutDestination through a role with no Kinesis permission returned {got!r}, expected "
        f"InvalidParameterException with {_UNDELIVERABLE!r}")
    leaked = _named(logs, destination, destination)
    assert leaked == [], f"the refused PutDestination still created {len(leaked)} destination(s)"

    iam.put_role_policy(RoleName=role, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-record"), "NoSuchEntity"))

    # The grant reaches CloudWatch Logs only after IAM propagation; retry the identical call.
    created = None
    delay = 2.0
    for attempt in range(10):
        try:
            created = put()["destination"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=destination),
                             "ResourceNotFoundException"))

    assert created["targetArn"] == stream_arn, "the created destination names another target"
    assert created["roleArn"] == role_arn, "the created destination names another role"
    listed = _named(logs, destination, destination)
    assert len(listed) == 1, f"DescribeDestinations lists {len(listed)} destination(s) by the name"
    assert listed[0]["targetArn"] == stream_arn and listed[0]["roleArn"] == role_arn, (
        "DescribeDestinations reports a target or role other than the one granted")

    iterator = _trim_horizon(kinesis, stream)
    records = []
    deadline = time.monotonic() + 60
    while not records:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        records.extend(page["Records"])
        iterator = page["NextShardIterator"]
        if not records:
            if time.monotonic() > deadline:
                raise AssertionError("the accepted destination left no test record in the stream")
            time.sleep(2)
    probe = {"id": "", "message": HEALTH_CHECK}
    for rec in records:
        body = json.loads(gzip.decompress(rec["Data"]))
        assert body["messageType"] == "CONTROL_MESSAGE", (
            f"a stream record has messageType {body['messageType']!r}, expected CONTROL_MESSAGE")
        assert (body["logGroup"], body["logStream"], body["subscriptionFilters"]) == ("", "", []), (
            f"the test record names a source: {body['logGroup']!r}, {body['logStream']!r}, "
            f"{body['subscriptionFilters']!r}")
        events = [{"id": e["id"], "message": e["message"]} for e in body["logEvents"]]
        assert events == [probe], f"the test record carries events {events!r}, expected [{probe!r}]"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
