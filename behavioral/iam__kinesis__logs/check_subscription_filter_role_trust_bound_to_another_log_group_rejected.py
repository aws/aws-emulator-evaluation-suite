"""subscription-filter-role-trust-bound-to-another-log-group-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-filter-role-trust-bound-to-another-log-group-rejected"
GROUP = "delivery-role-confused-deputy"
SERVICES = ["iam", "kinesis", "logs"]

_TAG = {"Key": "sim2real", "Value": "subscription-trust-source-arn"}
_REFUSAL = (
    "Could not deliver test message to specified Kinesis stream. "
    "Check if the given Kinesis stream is in ACTIVE state."
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=False)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _trust_for(ctx, group: str) -> str:
    """A trust policy letting CloudWatch Logs assume the role only on behalf of ``group``."""
    source = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"ArnLike": {"aws:SourceArn": source}},
        }],
    })


def _subscribe(logs, group: str, stream_arn: str, role_arn: str):
    return logs.put_subscription_filter(
        logGroupName=group, filterName="to-stream", filterPattern="",
        destinationArn=stream_arn, roleArn=role_arn,
    )


def _subscribe_retrying(logs, group: str, stream_arn: str, role_arn: str) -> None:
    """PutSubscriptionFilter, retried while a freshly written trust policy propagates."""
    for attempt in range(10):
        try:
            _subscribe(logs, group, stream_arn, role_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _lines_from(kinesis, stream: str, group: str, wanted: str, budget_s: float = 120) -> list[str]:
    """Messages the stream carries from ``group``, read until ``wanted`` is among them."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    lines: list[str] = []
    deadline = time.monotonic() + budget_s
    while wanted not in lines:
        if time.monotonic() > deadline:
            raise AssertionError(f"{wanted!r} never reached the stream; saw {lines!r}")
        out = kinesis.get_records(ShardIterator=it, Limit=100)
        it = out["NextShardIterator"]
        for rec in out["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if env.get("messageType") == "DATA_MESSAGE" and env["logGroup"] == group:
                lines.extend(e["message"] for e in env["logEvents"])
        time.sleep(3)
    return lines


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CloudWatch Logs assumes a subscription role with the log group as aws:SourceArn, so a trust
    bound to another group is refused; re-bound to the subscribing group, the same call delivers.
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-srcarn-")
    group_ctl = ctx.unique_name("sim2real-srcarn-ctl-")
    group_neg = ctx.unique_name("sim2real-srcarn-neg-")
    role_ctl = ctx.unique_name("sim2real-srcarn-rc-")
    role_neg = ctx.unique_name("sim2real-srcarn-rn-")

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={_TAG["Key"]: _TAG["Value"]},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]

    # Both roles trust CloudWatch Logs only on behalf of the control group.
    roles = {}
    for name in (role_ctl, role_neg):
        roles[name] = iam.create_role(
            RoleName=name, AssumeRolePolicyDocument=_trust_for(ctx, group_ctl), Tags=[_TAG]
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
        iam.put_role_policy(
            RoleName=name, PolicyName="deliver",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord",
                               "Resource": stream_arn}],
            }),
        )

    for group in (group_ctl, group_neg):
        logs.create_log_group(logGroupName=group, tags={_TAG["Key"]: _TAG["Value"]})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
        ctx.on_cleanup(_teardown(
            lambda g=group: logs.delete_subscription_filter(logGroupName=g, filterName="to-stream"),
            "ResourceNotFoundException",
        ))

    # Control: the group the trust names subscribes through its role.
    _subscribe_retrying(logs, group_ctl, stream_arn, roles[role_ctl])

    # Break one thing: the other group subscribes through a role whose trust names the control group.
    got = _refusal(lambda: _subscribe(logs, group_neg, stream_arn, roles[role_neg]))
    assert got == ("InvalidParameterException", _REFUSAL), (
        f"subscribing through a role trusted only for another group answered {got!r}"
    )
    left = logs.describe_subscription_filters(logGroupName=group_neg)["subscriptionFilters"]
    assert left == [], f"the refused call left {len(left)} subscription filter(s) on the group"

    # Restore: bind the same role's trust to the subscribing group; the identical call delivers.
    iam.update_assume_role_policy(RoleName=role_neg, PolicyDocument=_trust_for(ctx, group_neg))
    _subscribe_retrying(logs, group_neg, stream_arn, roles[role_neg])
    filters = logs.describe_subscription_filters(logGroupName=group_neg)["subscriptionFilters"]
    assert [(f["destinationArn"], f["roleArn"]) for f in filters] == [
        (stream_arn, roles[role_neg])
    ], f"the group lists {len(filters)} filter(s), expected one to the stream via the re-bound role"

    logs.create_log_stream(logGroupName=group_neg, logStreamName="app")
    marker = f"rebound-trust {ctx.unique_name('line-')}"
    logs.put_log_events(
        logGroupName=group_neg, logStreamName="app",
        logEvents=[{"timestamp": int(time.time() * 1000), "message": marker}],
    )
    lines = _lines_from(kinesis, stream, group_neg, marker)
    assert marker in lines, f"the re-bound subscription delivered {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
