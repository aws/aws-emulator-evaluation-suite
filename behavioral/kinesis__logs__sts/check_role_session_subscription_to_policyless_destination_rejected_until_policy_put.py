"""role-session-subscription-to-policyless-destination-rejected-until-policy-put."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-session-subscription-to-policyless-destination-rejected-until-policy-put"
GROUP = "subscription-destination"
SERVICES = ["kinesis", "logs", "sts"]

_TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _with_backoff(fn, code: str, attempts: int = 10):
    """Call ``fn`` until it stops raising ``code`` (IAM or policy propagation), at most ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        _teardown(undo, "NoSuchEntity")()


def _own_destination(logs, name: str) -> list:
    found = []
    for page in logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name):
        found.extend(d for d in page["destinations"] if d["destinationName"] == name)
    return found


def _data_envelopes(kinesis, stream: str, group: str, want: int, budget_s: float = 120.0) -> list:
    """DATA_MESSAGE envelopes for ``group`` read from the single shard until ``want`` lines arrived."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    found, lines = [], 0
    deadline = time.monotonic() + budget_s
    while True:
        batch = kinesis.get_records(ShardIterator=it, Limit=1000)
        it = batch["NextShardIterator"]
        for rec in batch["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if env.get("messageType") == "DATA_MESSAGE" and env.get("logGroup") == group:
                found.append(env)
                lines += len(env["logEvents"])
        if lines >= want:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"{lines} of {want} log line(s) reached {stream} in {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An assumed-role session of the owning account is refused a subscription to a destination
    PutDestination created without an access policy; once PutDestinationPolicy attaches one, the
    same session's subscription is accepted and its log lines arrive on the destination's stream.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDestination.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CreateDestination-Account.html
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    stem = ctx.unique_name("sim2real-xsvc-sdp-")
    stream, group, log_stream = f"{stem}-kds", f"{stem}-lg", "writer"
    dest, filt = f"{stem}-dest", f"{stem}-filter"

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    delivery_role = f"{stem}-cwl"
    trust_logs = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    delivery_arn = iam.create_role(RoleName=delivery_role, AssumeRolePolicyDocument=json.dumps(trust_logs),
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, delivery_role, "put-record"))
    iam.put_role_policy(RoleName=delivery_role, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}))

    logs.create_log_group(logGroupName=group, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=log_stream)
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    made = _with_backoff(lambda: logs.put_destination(
        destinationName=dest, targetArn=stream_arn, roleArn=delivery_arn, tags=_TAG),
        "InvalidParameterException")["destination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=dest),
                             "ResourceNotFoundException"))
    dest_arn = made["arn"]
    assert dest_arn == f"arn:aws:logs:{ctx.region}:{ctx.account}:destination:{dest}", (
        f"destination ARN has an unexpected form: {dest_arn.replace(ctx.account, '<account>')!r}")
    listed = _own_destination(logs, dest)
    assert len(listed) == 1, f"DescribeDestinations lists {len(listed)} destination(s) named {dest!r}"
    assert "accessPolicy" not in listed[0], (
        f"PutDestination alone attached an access policy: {listed[0].get('accessPolicy')!r}")

    caller_role = f"{stem}-session"
    trust_account = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    caller_arn = iam.create_role(RoleName=caller_role, AssumeRolePolicyDocument=json.dumps(trust_account),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, caller_role, "subscribe"))
    iam.put_role_policy(RoleName=caller_role, PolicyName="subscribe", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:PutSubscriptionFilter", "logs:DescribeSubscriptionFilters",
                       "logs:PutLogEvents"],
            "Resource": [group_arn, f"{group_arn}:*", dest_arn]}]}))
    creds = _with_backoff(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName="subscriber",
                                                  DurationSeconds=900), "AccessDenied")["Credentials"]
    session = ctx.client("logs", creds={"aws_access_key_id": creds["AccessKeyId"],
                                        "aws_secret_access_key": creds["SecretAccessKey"],
                                        "aws_session_token": creds["SessionToken"]})
    # The session's own permissions are live before the refusal is read.
    _with_backoff(lambda: session.describe_subscription_filters(logGroupName=group),
                  "AccessDeniedException")

    def subscribe():
        return session.put_subscription_filter(logGroupName=group, filterName=filt,
                                               filterPattern="", destinationArn=dest_arn)

    got = _refused(subscribe)
    assert got == ("AccessDeniedException",
                   f"User with accountId: {ctx.account} is not authorized to perform: "
                   f"logs:PutSubscriptionFilter on resource: {dest_arn}"), (
        f"a session subscribing to a policy-less destination answered "
        f"{(got[0], (got[1] or '').replace(ctx.account, '<account>'))!r}")
    stray = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert stray == [], f"the refused subscription left {len(stray)} filter(s) on the group"

    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": ctx.account},
        "Action": "logs:PutSubscriptionFilter", "Resource": dest_arn}]}
    logs.put_destination_policy(destinationName=dest, accessPolicy=json.dumps(access))
    stored = _own_destination(logs, dest)
    assert json.loads(stored[0]["accessPolicy"]) == access, (
        "DescribeDestinations does not hold the access policy PutDestinationPolicy attached")

    _with_backoff(subscribe, "AccessDeniedException")
    ctx.on_cleanup(_teardown(lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filt),
                             "ResourceNotFoundException"))
    filters = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert [(f["filterName"], f["destinationArn"]) for f in filters] == [(filt, dest_arn)], (
        f"the group's filters after the accepted subscription: {[f['filterName'] for f in filters]!r}")

    now = int(time.time() * 1000)
    lines = [f"session line {i} {stem}" for i in range(3)]
    session.put_log_events(logGroupName=group, logStreamName=log_stream,
                           logEvents=[{"timestamp": now + i, "message": m} for i, m in enumerate(lines)])
    envelopes = _data_envelopes(kinesis, stream, group, len(lines))
    delivered = [e["message"] for env in envelopes for e in env["logEvents"]]
    assert sorted(delivered) == sorted(lines), f"lines on the stream: {delivered!r}, sent {lines!r}"
    for env in envelopes:
        assert (env["owner"] == ctx.account, env["logStream"], env["subscriptionFilters"]) == (
            True, log_stream, [filt]), (
            f"envelope owner matches={env['owner'] == ctx.account}, logStream={env['logStream']!r}, "
            f"subscriptionFilters={env['subscriptionFilters']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
