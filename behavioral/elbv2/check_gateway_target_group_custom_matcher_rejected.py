"""gateway-target-group-custom-matcher-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-group-custom-matcher-rejected"
GROUP = "target-health"
SERVICES = ["elbv2"]

_FIXED_MATCHER = {"HttpCode": "200-399"}
# Single codes, a sub-range and a list, all inside the fixed range.
_NARROWER = ("200", "399", "200-299", "200,301")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GENEVE target group's HTTP health check matcher is fixed at 200-399: a narrower
    code, list or range, even 200, is a ValidationError on create and modify and changes nothing,
    while 200-399 is accepted.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.74.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch("vpc-[0-9a-f]{8,17}", vpc), f"VPC id has the form {vpc!r}"

    def geneve(name, **extra):
        return elb.create_target_group(
            Name=name, Protocol="GENEVE", Port=6081, VpcId=vpc, TargetType="ip",
            HealthCheckProtocol="HTTP", HealthCheckPort="80", HealthCheckPath="/",
            Tags=marker, **extra,
        )["TargetGroups"][0]

    refused_name = ctx.unique_name("sim2real-gwm-")[:32]
    # Registered before the create, so an unexpected acceptance still leaves nothing behind.
    ctx.on_cleanup(lambda: [
        _teardown(lambda a=t["TargetGroupArn"]: elb.delete_target_group(TargetGroupArn=a),
                  "TargetGroupNotFound")()
        for page in elb.get_paginator("describe_target_groups").paginate(PageSize=400)
        for t in page["TargetGroups"] if t["TargetGroupName"] == refused_name
    ])
    custom = ("ValidationError", "Custom health check matchers are not supported for the requested target group")
    for code in _NARROWER:
        got = _refusal(lambda c=code: geneve(refused_name, Matcher={"HttpCode": c}))
        assert got == custom, f"creating with matcher {code} answered {got!r}"
    absent = _refusal(lambda: elb.describe_target_groups(Names=[refused_name]))
    assert absent == ("TargetGroupNotFound", "One or more target groups not found"), (
        f"after the refused create the name described as {absent!r}"
    )

    kept_name = ctx.unique_name("sim2real-gwk-")[:32]
    tg = geneve(kept_name)
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn), "TargetGroupNotFound"))
    # A GENEVE group's id runs to 18 hex digits.
    arn_form = (
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}"
        rf":targetgroup/{re.escape(kept_name)}/[0-9a-f]{{16,18}}"
    )
    assert isinstance(arn, str) and re.fullmatch(arn_form, arn), f"target group ARN has the form {arn!r}"
    assert tg.get("Matcher") == _FIXED_MATCHER, f"a group created with no matcher holds {tg.get('Matcher')!r}"

    for code in _NARROWER:
        got = _refusal(lambda c=code: elb.modify_target_group(TargetGroupArn=arn, Matcher={"HttpCode": c}))
        assert got == custom, f"modifying to matcher {code} answered {got!r}"
        unchanged = elb.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0].get("Matcher")
        assert unchanged == _FIXED_MATCHER, f"a refused modify to {code} left the matcher at {unchanged!r}"

    accepted = elb.modify_target_group(TargetGroupArn=arn, Matcher=_FIXED_MATCHER)
    assert accepted["TargetGroups"][0].get("Matcher") == _FIXED_MATCHER, accepted["TargetGroups"]
    read_back = elb.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0].get("Matcher")
    assert read_back == _FIXED_MATCHER, f"matcher 200-399 read back as {read_back!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
