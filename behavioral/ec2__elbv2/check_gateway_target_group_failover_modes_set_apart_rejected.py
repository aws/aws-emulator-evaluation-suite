"""gateway-target-group-failover-modes-set-apart-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-group-failover-modes-set-apart-rejected"
GROUP = "gateway-target-failover"
SERVICES = ["ec2", "elbv2"]

_ON_DEREG = "target_failover.on_deregistration"
_ON_UNHEALTHY = "target_failover.on_unhealthy"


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


def _failover(elb, tg_arn: str) -> dict:
    attrs = elb.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs if a["Key"] in (_ON_DEREG, _ON_UNHEALTHY)}


def _settled(read, want: dict, *, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"failover attributes are {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Gateway Load Balancer target group refuses failover modes set to different values and
    keeps its current pair, while setting both to the same mode is accepted together.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/target-groups.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-gwfo-")[:32]

    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name},
                                        {"Key": "sim2real", "Value": CHECK}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    tg_arn = elb.create_target_group(
        Name=name, Protocol="GENEVE", Port=6081, VpcId=vpc, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckPort="80",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))

    initial = {_ON_DEREG: "no_rebalance", _ON_UNHEALTHY: "no_rebalance"}
    assert _failover(elb, tg_arn) == initial, (
        f"a new gateway target group has failover {_failover(elb, tg_arn)!r}, expected {initial!r}")

    got = _refusal(lambda: elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn,
        Attributes=[{"Key": _ON_DEREG, "Value": "rebalance"},
                    {"Key": _ON_UNHEALTHY, "Value": "no_rebalance"}]))
    want = ("ValidationError", f"Target group attribute keys '{_ON_UNHEALTHY}' and '{_ON_DEREG}' "
                               "must both be set to the same value for this target group")
    assert got == want, f"mismatched failover modes gave {got!r}, expected {want!r}"
    assert _failover(elb, tg_arn) == initial, (
        f"a refused change still moved failover to {_failover(elb, tg_arn)!r}")

    both = {_ON_DEREG: "rebalance", _ON_UNHEALTHY: "rebalance"}
    echoed = elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn, Attributes=[{"Key": k, "Value": v} for k, v in both.items()],
    )["Attributes"]
    echoed_pair = {a["Key"]: a["Value"] for a in echoed if a["Key"] in both}
    assert echoed_pair == both, f"the accepted change echoed {echoed_pair!r}, expected {both!r}"
    _settled(lambda: _failover(elb, tg_arn), both)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
