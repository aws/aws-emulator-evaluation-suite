"""gateway-target-group-network-stickiness-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-group-network-stickiness-type-rejected"
GROUP = "gateway-flow-stickiness"
SERVICES = ["ec2", "elbv2"]

_KEYS = ("stickiness.enabled", "stickiness.type")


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stickiness(elb, tg_arn: str) -> dict:
    attrs = elb.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs if a["Key"] in _KEYS}


def _converge(read, want: dict, *, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"stickiness attributes are {got!r}, expected {want!r}")
        time.sleep(2)


def _set(enabled: str, kind: str) -> list:
    return [{"Key": "stickiness.enabled", "Value": enabled}, {"Key": "stickiness.type", "Value": kind}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Gateway Load Balancer target group refuses the Network Load Balancer's source_ip flow
    stickiness and keeps its settings, while its own source_ip_dest_ip_proto type is accepted.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/target-groups.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-gwst-")[:32]

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name},
                                        {"Key": "sim2real", "Value": CHECK}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    tg_arn = elb.create_target_group(
        Name=name, Protocol="GENEVE", Port=6081, VpcId=vpc, TargetType="instance",
        HealthCheckProtocol="TCP", HealthCheckPort="80",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    before = _stickiness(elb, tg_arn)
    assert before.get("stickiness.enabled") == "false", (
        f"a new gateway target group has stickiness {before!r}, expected it disabled")

    got = _refusal(lambda: elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn, Attributes=_set("true", "source_ip")))
    want = ("ValidationError",
            "'source_ip' must be one of [source_ip_dest_ip_proto, source_ip_dest_ip]")
    assert got == want, f"source_ip stickiness gave {got!r}, expected {want!r}"
    assert _stickiness(elb, tg_arn) == before, (
        f"a refused change still moved stickiness to {_stickiness(elb, tg_arn)!r}")

    accepted = {"stickiness.enabled": "true", "stickiness.type": "source_ip_dest_ip_proto"}
    echoed = elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn, Attributes=_set("true", "source_ip_dest_ip_proto"))["Attributes"]
    echoed_pair = {a["Key"]: a["Value"] for a in echoed if a["Key"] in _KEYS}
    assert echoed_pair == accepted, f"accepted change echoed {echoed_pair!r}, expected {accepted!r}"
    _converge(lambda: _stickiness(elb, tg_arn), accepted)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
