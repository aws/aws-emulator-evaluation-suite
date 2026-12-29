"""unhealthy-state-attributes-on-alb-type-tcp-target-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unhealthy-state-attributes-on-alb-type-tcp-target-group-rejected"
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


def _attributes(elb, tg):
    rows = _paced(lambda: elb.describe_target_group_attributes(TargetGroupArn=tg))["Attributes"]
    return {r["Key"]: r["Value"] for r in rows}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disabling unhealthy connection termination is refused on a TCP target group of type alb,
    leaves its attributes as they were, and is accepted on a TCP target group of type ip.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.86.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    _shaped(vpc, r"vpc-[0-9a-f]+", "the VPC id")

    groups = {}
    for kind in ("alb", "ip"):
        name = ctx.unique_name(f"sim2real-uhs-{kind}-")[:32].rstrip("-")
        arn = _paced(lambda n=name, k=kind: elb.create_target_group(
            Name=n, Protocol="TCP", Port=80, VpcId=vpc, TargetType=k,
            Tags=label))["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_gone(lambda a=arn: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
        _shaped(arn, _tg_arn(ctx, name), f"the {kind}-type target group ARN")
        groups[kind] = arn
    assert groups["alb"] != groups["ip"], "the alb-type and ip-type groups share one ARN"

    before = _attributes(elb, groups["alb"])
    change = [{"Key": _TERMINATION, "Value": "false"}]
    got = _refused(lambda: elb.modify_target_group_attributes(
        TargetGroupArn=groups["alb"], Attributes=change))
    assert got == (
        "InvalidConfigurationRequest",
        f"A target group with TCP protocol does not support the attribute {_TERMINATION}",
    ), f"the alb-type group answered {got!r}"
    after = _attributes(elb, groups["alb"])
    assert after == before, (
        f"the refused change still altered the alb-type group's attributes: {before!r} -> {after!r}"
    )

    _paced(lambda: elb.modify_target_group_attributes(
        TargetGroupArn=groups["ip"], Attributes=change + [{"Key": _GRACE, "Value": "120"}]))
    ip_attrs = _attributes(elb, groups["ip"])
    assert ip_attrs.get(_TERMINATION) == "false", (
        f"the ip-type group read back termination {ip_attrs.get(_TERMINATION)!r}"
    )
    assert ip_attrs.get(_GRACE) == "120", (
        f"the ip-type group read back draining interval {ip_attrs.get(_GRACE)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
