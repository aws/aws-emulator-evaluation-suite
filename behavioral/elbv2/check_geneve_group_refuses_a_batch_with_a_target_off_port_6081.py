"""geneve-group-refuses-a-batch-with-a-target-off-port-6081."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "geneve-group-refuses-a-batch-with-a-target-off-port-6081"
GROUP = "target-registration"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.88.0.0/16"
_SUBNET_CIDR = "10.88.12.0/24"
_GENEVE_PORT = 6081
_OFF_PORT = 80


def _undo(call, *not_found: str):
    """Cleanup that runs ``call``; a resource already gone answers with one of ``not_found``."""

    def go() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return go


def _registered(elbv2, tg_arn: str) -> set:
    rows = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {(r["Target"]["Id"], r["Target"].get("Port")) for r in rows}


def _registered_once_settled(ctx, elbv2, tg_arn: str, want: set) -> set:
    """The registered set, re-read for a bounded while until it shows a registration just made."""
    left = ctx.time_left()
    until = time.monotonic() + max(5.0, min(60.0, (60.0 if left is None else left) - 30.0))
    while True:
        got = _registered(elbv2, tg_arn)
        if got == want or time.monotonic() >= until:
            return got
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GENEVE target group refuses a RegisterTargets batch in which one target names a port other
    than 6081, registers none of that batch, and takes the same batch with every target on 6081.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/target-groups.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-genport-")
    tags_ = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}]
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    tg_arn = elbv2.create_target_group(
        Name=name[-32:].strip("-"), Protocol="GENEVE", Port=_GENEVE_PORT, VpcId=vpc_id, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckPort="80", Tags=[{"Key": "sim2real", "Value": name}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_undo(lambda: elbv2.delete_target_group(TargetGroupArn=tg_arn), "TargetGroupNotFound"))

    hosts = [str(h) for h in ipaddress.ip_network(_SUBNET_CIDR).hosts()]
    first, second, third = hosts[20], hosts[21], hosts[22]
    elbv2.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": first, "Port": _GENEVE_PORT}])
    before = _registered_once_settled(ctx, elbv2, tg_arn, {(first, _GENEVE_PORT)})
    assert before == {(first, _GENEVE_PORT)}, f"after one registration the group holds {before!r}"

    batch = [{"Id": second, "Port": _GENEVE_PORT}, {"Id": third, "Port": _OFF_PORT}]
    try:
        out = elbv2.register_targets(TargetGroupArn=tg_arn, Targets=batch)
    except ClientError as err:
        got = (
            err.response["ResponseMetadata"]["HTTPStatusCode"],
            err.response["Error"]["Code"],
            err.response["Error"].get("Message"),
        )
    else:
        raise AssertionError(f"a batch with a target on port {_OFF_PORT} was accepted: {out!r}")
    want = (400, "ValidationError", f"Port must be {_GENEVE_PORT} for targets on a GENEVE target group.")
    assert got == want, f"the batch with a target on port {_OFF_PORT} was refused with {got!r}, expected {want!r}"

    after = _registered(elbv2, tg_arn)
    assert after == before, f"the refused batch changed the registered targets from {before!r} to {after!r}"

    elbv2.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": t["Id"], "Port": _GENEVE_PORT} for t in batch])
    full = {(first, _GENEVE_PORT), (second, _GENEVE_PORT), (third, _GENEVE_PORT)}
    control = _registered_once_settled(ctx, elbv2, tg_arn, full)
    assert control == full, (
        f"the same batch with every target on port {_GENEVE_PORT} leaves the group holding {control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
