"""instance-tag-reserved-aws-prefix-rejected-whole-request."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-tag-reserved-aws-prefix-rejected-whole-request"
GROUP = "tagging"
SERVICES = ["connect"]

_RESERVED_KEY = "aws:stage"
_NEIGHBOUR_KEY = "awsx:stage"
_COMPANION_KEY = "sim2real-companion"


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(interval_s)


def _delete_instance(connect, instance_id: str, *, budget_s: float = 50.0) -> None:
    """DeleteInstance, then read until DescribeInstance answers not-found."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still describable {budget_s}s after DeleteInstance")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _wait_active(connect, instance_id: str, budget_s: float) -> dict:
    """Read DescribeInstance until the instance is ACTIVE; CREATION_FAILED ends the wait."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        instance = connect.describe_instance(InstanceId=instance_id)["Instance"]
        status = instance["InstanceStatus"]
        if status == "ACTIVE":
            return instance
        assert status != "CREATION_FAILED", (
            f"instance reached CREATION_FAILED: {instance.get('StatusReason')!r}"
        )
        assert time.monotonic() < deadline, f"instance still {status!r} after {budget_s:.0f}s"
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _tags(connect, arn: str) -> dict:
    return connect.list_tags_for_resource(resourceArn=arn)["tags"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource on an instance refuses a map holding one key with the reserved aws: prefix,
    applying none of its keys, while a key that only starts with the letters aws is accepted.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-behav-cxtag-")

    # Registered first so LIFO reaps any instance log group after the instance is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/connect/{alias}"))

    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": "instance-tag-prefix"},
    )
    instance_id = created["Id"]
    instance_arn = created["Arn"]
    ctx.on_cleanup(lambda iid=instance_id: _delete_instance(connect, iid))

    _wait_active(connect, instance_id, min(600.0, _wait_budget(ctx, 60.0)))

    connect.tag_resource(resourceArn=instance_arn, tags={_NEIGHBOUR_KEY: "control"})
    after_control = _tags(connect, instance_arn)
    assert after_control.get(_NEIGHBOUR_KEY) == "control", (
        f"the legal key {_NEIGHBOUR_KEY!r} did not read back: {after_control!r}"
    )

    code, message = _refusal(
        lambda: connect.tag_resource(
            resourceArn=instance_arn,
            tags={_COMPANION_KEY: "refused-with-it", _RESERVED_KEY: "refused"},
        )
    )
    expected = (
        "BadRequestException",
        "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)",
    )
    assert (code, message) == expected, (
        f"TagResource with {_RESERVED_KEY!r} was refused with {code!r}: {message!r}"
    )

    after_refusal = _tags(connect, instance_arn)
    assert _RESERVED_KEY not in after_refusal, (
        f"the refused reserved key was stored: {after_refusal!r}"
    )
    assert _COMPANION_KEY not in after_refusal, (
        f"a legal key from the refused request was stored: {after_refusal!r}"
    )
    assert after_refusal == after_control, (
        f"tags changed across the refused request: {after_control!r} -> {after_refusal!r}"
    )

    described = connect.describe_instance(InstanceId=instance_id)["Instance"]
    assert described.get("Tags") == after_control, (
        f"DescribeInstance tags {described.get('Tags')!r} differ from {after_control!r}"
    )

    # The same request without the reserved key is accepted, so the refusal is that key's alone.
    connect.tag_resource(resourceArn=instance_arn, tags={_COMPANION_KEY: "refused-with-it"})
    after_companion = _tags(connect, instance_arn)
    assert after_companion == {**after_control, _COMPANION_KEY: "refused-with-it"}, (
        f"the companion key alone did not read back beside the earlier tags: {after_companion!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
