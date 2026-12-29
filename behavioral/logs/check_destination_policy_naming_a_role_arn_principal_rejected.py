"""destination-policy-naming-a-role-arn-principal-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "destination-policy-naming-a-role-arn-principal-rejected"
GROUP = "subscription-destination"
SERVICES = ["logs"]

_MARK = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _until_not(fn, *codes: str, attempts: int = 10):
    """Call ``fn`` again while it raises one of ``codes`` (a new role or session still
    propagating), bounded."""
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == attempts - 1:
                raise
            time.sleep(min(2 ** n, 16))
    raise AssertionError("unreachable")


def _make_role(ctx, iam, name: str, trust: dict, policy: dict) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected form: {arn.replace(ctx.account, '<a>')!r}")
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _settled(read, ok, attempts: int = 10):
    """Re-read until ``ok(value)`` holds (a write still propagating), bounded; the last value."""
    for n in range(attempts):
        value = read()
        if ok(value) or n == attempts - 1:
            return value
        time.sleep(min(2 ** n, 8) / 2)
    raise AssertionError("unreachable")


def _stored_policy(logs, name: str):
    rows = []
    for page in logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name):
        rows.extend(d for d in page["destinations"] if d["destinationName"] == name)
    assert len(rows) == 1, f"DescribeDestinations lists {len(rows)} destination(s) named {name!r}"
    return rows[0].get("accessPolicy")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A destination access policy grants accounts only: one naming the caller's IAM role ARN is
    refused, stores nothing and the role's subscription stays refused, while the same policy naming
    the bare account ID is stored and lets that role subscribe.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDestinationPolicy.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CreateDestination.html
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    base = ctx.unique_name("sim2real-dparn-")
    stream, group, dest, filt = f"{base}-s", f"{base}-g", f"{base}-d", "to-destination"

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_MARK)
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stream/{re.escape(stream)}", stream_arn), (
        f"stream ARN has an unexpected form: {stream_arn.replace(ctx.account, '<a>')!r}")

    writer_arn = _make_role(ctx, iam, f"{base}-w", {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]})

    logs.create_log_group(logGroupName=group, tags=_MARK)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    # PutDestination test-writes through the new role, refused until the role propagates.
    made = _until_not(lambda: logs.put_destination(
        destinationName=dest, targetArn=stream_arn, roleArn=writer_arn, tags=_MARK),
        "InvalidParameterException")["destination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=dest),
                             "ResourceNotFoundException"))
    dest_arn = made["arn"]
    partition = stream_arn.split(":")[1]
    assert re.fullmatch(rf"arn:{partition}:logs:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"destination:{re.escape(dest)}", dest_arn), (
        f"destination ARN has an unexpected form: {dest_arn.replace(ctx.account, '<account>')!r}")
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    subscriber_arn = _make_role(ctx, iam, f"{base}-sub", {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:PutSubscriptionFilter", "logs:DescribeSubscriptionFilters"],
            "Resource": [group_arn, f"{group_arn}:*", dest_arn]}]})
    creds = _until_not(lambda: sts.assume_role(RoleArn=subscriber_arn, RoleSessionName="subscriber",
                                               DurationSeconds=900), "AccessDenied")["Credentials"]
    session = ctx.client("logs", creds={"aws_access_key_id": creds["AccessKeyId"],
                                        "aws_secret_access_key": creds["SecretAccessKey"],
                                        "aws_session_token": creds["SessionToken"]})
    _until_not(lambda: session.describe_subscription_filters(logGroupName=group),
               "AccessDeniedException", "UnrecognizedClientException")

    def grant(principal: str) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": principal},
            "Action": "logs:PutSubscriptionFilter", "Resource": dest_arn}]})

    def subscribe():
        return session.put_subscription_filter(logGroupName=group, filterName=filt,
                                               filterPattern="", destinationArn=dest_arn)

    ctx.on_cleanup(_teardown(lambda: logs.delete_subscription_filter(
        logGroupName=group, filterName=filt), "ResourceNotFoundException"))

    got = _refusal(lambda: logs.put_destination_policy(destinationName=dest,
                                                       accessPolicy=grant(subscriber_arn)))
    assert got == ("InvalidParameterException",
                   f"Principal section of policy contains ARN instead of account ID: "
                   f"{subscriber_arn}"), (
        f"a policy naming a role ARN answered {(got[0], (got[1] or '').replace(ctx.account, '<a>'))!r}")
    left = _stored_policy(logs, dest)
    assert left is None, f"the refused policy left an access policy on the destination: {left!r}"

    denied = _refusal(subscribe)
    assert denied == ("AccessDeniedException",
                      f"User with accountId: {ctx.account} is not authorized to perform: "
                      f"logs:PutSubscriptionFilter on resource: {dest_arn}"), (
        f"subscribing after the refused policy answered "
        f"{(denied[0], (denied[1] or '').replace(ctx.account, '<a>'))!r}")
    none_yet = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert none_yet == [], f"the refused subscription left {len(none_yet)} filter(s) on the group"

    accepted = grant(ctx.account)
    logs.put_destination_policy(destinationName=dest, accessPolicy=accepted)
    stored = _settled(lambda: _stored_policy(logs, dest), lambda v: v is not None)
    assert stored is not None and json.loads(stored) == json.loads(accepted), (
        f"the account-ID policy was not stored as sent: {(stored or '').replace(ctx.account, '<a>')!r}")

    _until_not(subscribe, "AccessDeniedException")
    filters = _settled(
        lambda: logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"],
        bool)
    assert [(f["filterName"], f["destinationArn"]) for f in filters] == [(filt, dest_arn)], (
        f"filters on the group after the accepted subscription: {[f['filterName'] for f in filters]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
