"""subscription-filter-to-deleted-destination-arn-rejected-until-recreated."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-filter-to-deleted-destination-arn-rejected-until-recreated"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "logs"]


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success is a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _put_destination(logs, **kwargs) -> dict:
    """PutDestination, retried while the new role's trust and grant propagate to CloudWatch Logs."""
    delay = 2.0
    for attempt in range(10):
        try:
            return logs.put_destination(**kwargs)["destination"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _named_destinations(logs, name: str) -> list[dict]:
    found = []
    for page in logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name):
        found += [d for d in page["destinations"] if d["destinationName"] == name]
    return found


def _messages(kinesis, stream: str, budget: float, until) -> list[dict]:
    """Decoded subscription payloads on the one-shard stream, read until ``until(payloads)``."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    payloads: list[dict] = []
    deadline = time.monotonic() + budget
    while not until(payloads):
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(payloads)} payload(s) on the stream, none holding the event")
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        payloads += [json.loads(gzip.decompress(r["Data"])) for r in out["Records"]]
        iterator = out["NextShardIterator"]
        if not out["Records"]:
            time.sleep(2)
    return payloads


def _delivered(payloads: list[dict], marker: str) -> bool:
    return any(p.get("messageType") == "DATA_MESSAGE"
               and any(marker in e["message"] for e in p.get("logEvents", [])) for p in payloads)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A subscription filter naming the ARN PutDestination returned is refused once the destination
    is deleted, and refused again after it is re-created under that ARN with no access policy;
    with a policy for the account it is accepted and delivers new events to the Kinesis stream.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CreateDestination.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CreateDestination-Account.html
    """
    kinesis = ctx.client("kinesis")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-dstarn-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    while (summary := kinesis.describe_stream_summary(StreamName=stream)[
            "StreamDescriptionSummary"])["StreamStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r}, never ACTIVE")
        time.sleep(2)
    stream_arn = summary["StreamARN"]
    partition = stream_arn.split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-dstarn-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringLike": {
            "aws:SourceArn": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="put", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put"),
                             "NoSuchEntity"))

    group = ctx.unique_name("/sim2real/xsvc-dstarn-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="events")

    name = ctx.unique_name("sim2real-xsvc-dstarn-")
    made = _put_destination(logs, destinationName=name, targetArn=stream_arn, roleArn=role_arn,
                            tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=name),
                             "ResourceNotFoundException"))
    dest_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:destination:{name}"
    assert made["arn"] == dest_arn, "PutDestination returned an ARN not of the destination form"
    assert [d["arn"] for d in _named_destinations(logs, name)] == [dest_arn], (
        "DescribeDestinations does not list the destination under the ARN PutDestination returned"
    )

    logs.delete_destination(destinationName=name)
    assert _named_destinations(logs, name) == [], "the deleted destination is still described"

    flt = "to-destination"
    got = _refused(lambda: logs.put_subscription_filter(
        logGroupName=group, filterName=flt, filterPattern="", destinationArn=dest_arn))
    assert got == ("ResourceNotFoundException", "The specified destination does not exist."), (
        f"a filter naming the deleted destination's ARN answered {got!r}"
    )
    listed = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert listed == [], f"the refused filter still left {len(listed)} filter(s) on the log group"

    # An event logged while no filter exists is never delivered: subscriptions do not backfill.
    early = ctx.unique_name("early-")
    logs.put_log_events(logGroupName=group, logStreamName="events",
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": early}])

    again = _put_destination(logs, destinationName=name, targetArn=stream_arn, roleArn=role_arn,
                             tags={"sim2real": CHECK})
    assert again["arn"] == dest_arn, "the re-created destination came back under another ARN"
    assert "accessPolicy" not in again, "PutDestination associated an access policy by itself"

    # PutDestination sets no access policy, so even the owning account may not subscribe yet.
    denied = _refused(lambda: logs.put_subscription_filter(
        logGroupName=group, filterName=flt, filterPattern="", destinationArn=dest_arn))
    assert denied[0] == "AccessDeniedException", (
        f"a filter naming the policy-less destination answered code {denied[0]!r}"
    )
    assert re.fullmatch(
        r"User with accountId: \d{12} is not authorized to perform: logs:PutSubscriptionFilter"
        r" on resource: arn:aws[a-z-]*:logs:[a-z0-9-]+:\d{12}:destination:\S+", denied[1]), (
        f"a filter naming the policy-less destination answered message {denied[1]!r}"
    )
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": ctx.account},
        "Action": "logs:PutSubscriptionFilter", "Resource": dest_arn}]}
    logs.put_destination_policy(destinationName=name, accessPolicy=json.dumps(policy))
    delay = 2.0
    for attempt in range(10):
        try:
            logs.put_subscription_filter(logGroupName=group, filterName=flt, filterPattern="",
                                         destinationArn=dest_arn)
            break
        except ClientError as exc:
            # The new access policy takes effect after it propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_teardown(lambda: logs.delete_subscription_filter(logGroupName=group,
                                                                     filterName=flt),
                             "ResourceNotFoundException"))

    late = ctx.unique_name("late-")
    logs.put_log_events(logGroupName=group, logStreamName="events",
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": late}])
    payloads = _messages(kinesis, stream, 240, lambda ps: _delivered(ps, late))
    assert not _delivered(payloads, early), "an event logged before the filter existed was delivered"
    hit = next(p for p in payloads if _delivered([p], late))
    assert (hit["logGroup"], hit["logStream"], hit["subscriptionFilters"]) == (group, "events", [flt]), (
        f"the delivered payload names {hit['logGroup']!r}/{hit['logStream']!r} "
        f"through {hit['subscriptionFilters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
