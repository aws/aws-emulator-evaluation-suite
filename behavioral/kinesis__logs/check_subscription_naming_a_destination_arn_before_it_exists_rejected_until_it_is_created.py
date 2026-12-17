"""subscription-naming-a-destination-arn-before-it-exists-rejected-until-it-is-created."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-naming-a-destination-arn-before-it-exists-rejected-until-it-is-created"
GROUP = "destination-delivery"
SERVICES = ["kinesis", "logs"]

_FILTER = "to-destination"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _backoff(step: str, fn, *codes: str):
    """``fn()``, re-sent with backoff while a just-made grant or resource still answers ``codes``."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in codes:
                raise
            if attempt == 9:
                raise AssertionError(f"{step}: still {code} after 10 attempts: "
                                     f"{exc.response['Error']['Message']!r}") from exc
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError(f"{step}: no attempt was made")


def _named(logs, name: str) -> list:
    pages = logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name)
    return [d for page in pages for d in page["destinations"] if d["destinationName"] == name]


class _Shard:
    """Reads the stream's one shard from its start and collects delivered log lines."""

    def __init__(self, kinesis, stream: str):
        self.kinesis = kinesis
        shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
        self.it = kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                             ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        self.lines: list = []
        self.filters: set = set()

    def wait_for(self, want: list) -> None:
        deadline = time.monotonic() + 150
        while not set(want) <= set(self.lines):
            page = self.kinesis.get_records(ShardIterator=self.it, Limit=100)
            self.it = page["NextShardIterator"]
            for rec in page["Records"]:
                body = json.loads(gzip.decompress(rec["Data"]))
                if body["messageType"] == "DATA_MESSAGE":
                    self.lines.extend(e["message"] for e in body["logEvents"])
                    self.filters.update(body["subscriptionFilters"])
            if time.monotonic() > deadline:
                raise AssertionError(f"after 150 s the stream holds {self.lines!r}, not {want!r}")
            if not page["Records"]:
                time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A subscription naming a destination ARN that does not exist yet is refused and creates
    nothing; PutDestination under that name returns that ARN, and the same subscription then delivers.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-dstnew-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})

    def drop_stream() -> None:
        kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_teardown(drop_stream, "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-dstnew-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="write"), "NoSuchEntity"))

    group = ctx.unique_name("sim2real-xsvc-dstnew-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="web")

    name = ctx.unique_name("sim2real-xsvc-dstnew-")
    partition = stream_arn.split(":")[1]
    dest_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:destination:{name}"

    def subscribe():
        return logs.put_subscription_filter(logGroupName=group, filterName=_FILTER,
                                            filterPattern="", destinationArn=dest_arn)

    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=_FILTER),
        "ResourceNotFoundException"))

    # The ARN names a destination this account has never created.
    got = _refusal(subscribe)
    assert got == ("ResourceNotFoundException", "The specified destination does not exist."), (
        f"a subscription naming a destination that does not exist returned {got!r}")
    left = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert left == [], f"the refused subscription left {len(left)} filter(s) on the group"

    made = _backoff("PutDestination", lambda: logs.put_destination(
        destinationName=name, targetArn=stream_arn, roleArn=role_arn,
        tags={"sim2real": CHECK})["destination"], "InvalidParameterException")
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=name),
                             "ResourceNotFoundException"))
    assert made["arn"] == dest_arn, f"PutDestination returned arn {made['arn']!r}, not {dest_arn!r}"
    assert [d["arn"] for d in _named(logs, name)] == [dest_arn], (
        "DescribeDestinations does not list the new destination under the ARN PutDestination returned")

    # The destination's access policy names only its own account.
    logs.put_destination_policy(destinationName=name, accessPolicy=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": ctx.account},
            "Action": "logs:PutSubscriptionFilter", "Resource": dest_arn}]}))

    # The identical call, re-sent while the new destination and its policy take effect.
    _backoff("subscription to the created destination", subscribe,
             "AccessDeniedException", "ResourceNotFoundException")
    filters = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert [(f["filterName"], f["destinationArn"]) for f in filters] == [(_FILTER, dest_arn)], (
        f"the group's subscription filters are {filters!r}")

    shard = _Shard(kinesis, stream)
    lines = ["first line through the destination", "second line through the destination"]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="web", logEvents=[
        {"timestamp": now_ms + i, "message": line} for i, line in enumerate(lines)])
    shard.wait_for(lines)
    assert sorted(shard.lines) == sorted(lines), f"the stream received {shard.lines!r}"
    assert shard.filters == {_FILTER}, f"delivered records name filters {sorted(shard.filters)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
