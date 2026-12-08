"""describe-subscription-filters-limit-one-walks-both-filters-by-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-subscription-filters-limit-one-walks-both-filters-by-token"
GROUP = "pagination"
SERVICES = ["logs"]

_TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s: float, floor_s: float = 20.0) -> float:
    """Seconds a wait may take: ``cap_s`` trimmed to the check's remaining time, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _put_filter(ctx, logs, group: str, name: str, stream_arn: str, role_arn: str) -> None:
    """PutSubscriptionFilter, retried until a deadline while the new role is not yet usable by the service."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    delay = 2.0
    while True:
        try:
            logs.put_subscription_filter(
                logGroupName=group,
                filterName=name,
                filterPattern="",
                destinationArn=stream_arn,
                roleArn=role_arn,
            )
            return
        except ClientError as exc:
            # A freshly created role takes a while before the test record it sends is accepted.
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            if time.monotonic() + delay > deadline:
                raise AssertionError(f"PutSubscriptionFilter for {name!r} was still refused at the deadline: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeSubscriptionFilters with limit=1 returns one filter and a nextToken, and passing
    that token back returns the log group's other filter, with no filter twice and no final token.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeSubscriptionFilters.html
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-sfpage-ks-")
    kinesis.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{ctx.region}:{ctx.account}:stream/{re.escape(stream)}", stream_arn
    ), f"stream ARN has an unexpected shape: {stream_arn!r}"

    group = ctx.unique_name("sim2real-sfpage-lg-")
    role = ctx.unique_name("sim2real-sfpage-role-")
    policy = "put-into-own-stream"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "logs.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringLike": {
                        "aws:SourceArn": f"arn:*:logs:{ctx.region}:{ctx.account}:*"
                    }
                },
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN has an unexpected shape: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}
                ],
            }
        ),
    )

    logs.create_log_group(logGroupName=group, tags=_TAG)
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    prefix = ctx.unique_name("sim2real-sfpage-f-")
    own = [f"{prefix}-first", f"{prefix}-second"]
    for name in own:
        _put_filter(ctx, logs, group, name, stream_arn, role_arn)
        ctx.on_cleanup(
            _teardown(
                lambda n=name: logs.delete_subscription_filter(logGroupName=group, filterName=n),
                "ResourceNotFoundException",
            )
        )

    # Both filters are listed in one unpaged read before paging begins.
    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while True:
        whole = logs.describe_subscription_filters(
            logGroupName=group, filterNamePrefix=prefix, limit=50
        )
        listed = sorted(f["filterName"] for f in whole["subscriptionFilters"])
        if listed == sorted(own):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged read listed {listed!r}, expected {sorted(own)!r}")
        time.sleep(2)
    assert "nextToken" not in whole, (
        f"an unpaged read of both filters still returned a nextToken: {sorted(whole)!r}"
    )

    first = logs.describe_subscription_filters(logGroupName=group, filterNamePrefix=prefix, limit=1)
    first_names = [f["filterName"] for f in first["subscriptionFilters"]]
    assert len(first_names) == 1, f"limit=1 returned {len(first_names)} filters: {first_names!r}"
    token = first.get("nextToken")
    assert token, f"a full first page of 1 of 2 filters carried no nextToken: {sorted(first)!r}"

    rest: list[str] = []
    walk_deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while token:
        if time.monotonic() > walk_deadline:
            raise AssertionError(f"the filters still carried a nextToken at the deadline; read {rest!r}")
        page = logs.describe_subscription_filters(
            logGroupName=group, filterNamePrefix=prefix, limit=1, nextToken=token
        )
        names = [f["filterName"] for f in page["subscriptionFilters"]]
        assert len(names) <= 1, f"a limit=1 page returned {len(names)} filters: {names!r}"
        rest.extend(names)
        token = page.get("nextToken")

    walked = first_names + rest
    assert len(walked) == len(set(walked)), f"a filter was returned twice across pages: {walked!r}"
    assert sorted(walked) == sorted(own), (
        f"the pages held {sorted(walked)!r}, expected exactly {sorted(own)!r}"
    )
    assert rest == [n for n in own if n not in first_names], (
        f"the continuation held {rest!r}, not the filter the first page left out"
    )
    assert all(f["destinationArn"] == stream_arn for f in whole["subscriptionFilters"]), (
        f"a filter names another destination: {[f['destinationArn'] == stream_arn for f in whole['subscriptionFilters']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
