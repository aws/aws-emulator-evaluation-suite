"""alb-type-target-group-attribute-change-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-type-target-group-attribute-change-rejected"
GROUP = "target-group-attributes"
SERVICES = ["elbv2"]

_TAG = [{"Key": "sim2real", "Value": "alb-type-attribute-change"}]
_DELAY_KEY = "deregistration_delay.timeout_seconds"
_NEW_DELAY = "45"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it matches ``pattern`` in full; any other form raises."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern!r}"
    )
    return value


def _tg_arn(ctx, name: str) -> str:
    """The documented ARN form of a target group this check named."""
    return (rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":targetgroup/{re.escape(name)}/[0-9a-f]{{16}}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _attrs(elb, arn):
    rows = elb.describe_target_group_attributes(TargetGroupArn=arn)["Attributes"]
    return {r["Key"]: r["Value"] for r in rows}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A target group of type alb keeps its default attributes: changing one is refused and leaves
    it unchanged, while the same change on a TCP group of type ip is accepted and reads back.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/application-load-balancer-target.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    base = ctx.unique_name("sim2real-at-")

    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
    )["Vpc"]["VpcId"]
    _shaped(vpc, r"vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?", "VpcId")
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))

    ip_name, alb_name = f"{base}-ip", f"{base}-alb"
    ip_tg = elb.create_target_group(
        Name=ip_name, Protocol="TCP", Port=80, VpcId=vpc, TargetType="ip", Tags=_TAG,
    )["TargetGroups"][0]["TargetGroupArn"]
    _shaped(ip_tg, _tg_arn(ctx, ip_name), "ip TargetGroupArn")
    ctx.on_cleanup(_teardown(lambda a=ip_tg: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
    alb_tg = elb.create_target_group(
        Name=alb_name, Protocol="TCP", Port=80, VpcId=vpc, TargetType="alb", Tags=_TAG,
    )["TargetGroups"][0]["TargetGroupArn"]
    _shaped(alb_tg, _tg_arn(ctx, alb_name), "alb TargetGroupArn")
    ctx.on_cleanup(_teardown(lambda a=alb_tg: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))

    change = [{"Key": _DELAY_KEY, "Value": _NEW_DELAY}]

    # The legal neighbour: the same change on an ip group is accepted and reads back.
    elb.modify_target_group_attributes(TargetGroupArn=ip_tg, Attributes=change)
    ip_delay = _attrs(elb, ip_tg).get(_DELAY_KEY)
    assert ip_delay == _NEW_DELAY, f"ip group delay read {ip_delay!r}, expected {_NEW_DELAY!r}"

    before = _attrs(elb, alb_tg)
    assert _DELAY_KEY in before, f"alb group lists no {_DELAY_KEY!r}: {before!r}"
    assert before[_DELAY_KEY] != _NEW_DELAY, f"alb group already reads {before[_DELAY_KEY]!r}"

    got = _refusal(lambda: elb.modify_target_group_attributes(
        TargetGroupArn=alb_tg, Attributes=change))
    want = ("InvalidConfigurationRequest",
            f"The value of '{_DELAY_KEY}' cannot be modified"
            " for target groups with target type 'alb'")
    assert got == want, f"alb group attribute change answered {got!r}, expected {want!r}"

    after = _attrs(elb, alb_tg)
    assert after == before, f"refused change still altered the alb group: {before!r} -> {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
