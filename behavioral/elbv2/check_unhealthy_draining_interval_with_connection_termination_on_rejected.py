"""unhealthy-draining-interval-with-connection-termination-on-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unhealthy-draining-interval-with-connection-termination-on-rejected"
GROUP = "target-group-attributes"
SERVICES = ["elbv2"]

_TERMINATION = "target_health_state.unhealthy.connection_termination.enabled"
_GRACE = "target_health_state.unhealthy.draining_interval_seconds"
_SLOW_DOWN = ("Throttling", "ThrottlingException", "RequestLimitExceeded")


def _paced(fn):
    """Call ``fn``; a throttle is retried a few times with backoff, anything else raises."""
    pause = 1.0
    for attempt in range(7):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SLOW_DOWN or attempt == 6:
                raise
            time.sleep(pause)
            pause *= 2


def _gone(undo, *missing):
    """A teardown running ``undo()``; only the resource's own not-found codes count as done."""

    def run() -> None:
        try:
            _paced(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run


def _shaped(value, pattern, what):
    """``value`` when it fully matches ``pattern``; otherwise raise naming its kind."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} did not have its documented form: {value!r}"
    )
    return value


def _tg_arn(ctx, name):
    """The pattern of a target group ARN for ``name`` in the run's Region and account."""
    return (rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"targetgroup/{re.escape(name)}/[0-9a-f]+")


def _refused(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        out = _paced(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _pair(elb, tg):
    """The group's (termination, draining interval) values as its attributes read back."""
    rows = _paced(lambda: elb.describe_target_group_attributes(TargetGroupArn=tg))["Attributes"]
    attrs = {r["Key"]: r["Value"] for r in rows}
    return attrs.get(_TERMINATION), attrs.get(_GRACE)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unhealthy draining interval is refused while unhealthy connection termination is still on,
    leaves the group unchanged, and is accepted once the same request also turns termination off.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.88.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    _shaped(vpc, r"vpc-[0-9a-f]+", "the VPC id")

    name = ctx.unique_name("sim2real-udi-")[:32].rstrip("-")
    tg = _paced(lambda: elb.create_target_group(
        Name=name, Protocol="TCP", Port=80, VpcId=vpc, TargetType="ip",
        Tags=label))["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_gone(lambda a=tg: elb.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound"))
    _shaped(tg, _tg_arn(ctx, name), "the target group ARN")

    start = _pair(elb, tg)
    assert start == ("true", "0"), f"a new TCP group read (termination, interval) {start!r}"

    grace = [{"Key": _GRACE, "Value": "300"}]
    got = _refused(lambda: elb.modify_target_group_attributes(TargetGroupArn=tg, Attributes=grace))
    assert got == (
        "InvalidConfigurationRequest",
        f"You cannot have both '{_TERMINATION}' and '{_GRACE}' enabled on a target group",
    ), f"the interval alone was answered {got!r}"
    held = _pair(elb, tg)
    assert held == start, f"the refused interval still changed the group: {start!r} -> {held!r}"

    _paced(lambda: elb.modify_target_group_attributes(
        TargetGroupArn=tg, Attributes=[{"Key": _TERMINATION, "Value": "false"}] + grace))
    done = _pair(elb, tg)
    assert done == ("false", "300"), f"after turning termination off the group read {done!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
