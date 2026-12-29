"""geneve-target-registered-on-a-port-other-than-6081-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "geneve-target-registered-on-a-port-other-than-6081-rejected"
GROUP = "target-registration"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.84.0.0/16"
_SUBNET_CIDR = "10.84.5.0/24"
_APPLIANCE_IP = "10.84.5.41"
_GENEVE_PORT = 6081
_WRONG_PORT = 6080


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; acceptance is itself a failure."""
    try:
        accepted = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted instead of refused: {accepted!r}")


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _rows_for(elb, tg_arn: str) -> list:
    """Every target the group lists, as ``(id, port, state, reason)``."""
    rows = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return sorted(
        (r["Target"]["Id"], r["Target"].get("Port"), r["TargetHealth"].get("State"),
         r["TargetHealth"].get("Reason"))
        for r in rows
    )


def _until_listed(ctx, elb, tg_arn: str, want: list) -> list:
    """Re-read the group's targets until they equal ``want``, within the check's budget."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    end = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        rows = _rows_for(elb, tg_arn)
        if rows == want:
            return rows
        if time.monotonic() > end:
            raise AssertionError(f"the target group lists {rows!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GENEVE target group takes targets only on port 6081: another port is refused with
    ValidationError and nothing is registered, while the same address on 6081 registers.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-gnv-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tag_spec("vpc", name))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))

    tg = elb.create_target_group(
        Name=name, Protocol="GENEVE", Port=_GENEVE_PORT, VpcId=vpc_id, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckPort="80",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]
    tg_arn = tg["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=tg_arn: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
    assert (tg["Protocol"], tg["Port"]) == ("GENEVE", _GENEVE_PORT), (
        f"the target group was created as {tg['Protocol']!r}:{tg['Port']!r}")

    got = _refusal(lambda: elb.register_targets(
        TargetGroupArn=tg_arn, Targets=[{"Id": _APPLIANCE_IP, "Port": _WRONG_PORT}]))
    want = ("ValidationError",
            f"Port must be {_GENEVE_PORT} for targets on a GENEVE target group.")
    assert got == want, f"registering on port {_WRONG_PORT} returned {got!r}, expected {want!r}"

    # Nothing was registered by the refused request.
    listed = _rows_for(elb, tg_arn)
    assert listed == [], f"the refused registration left targets in the group: {listed!r}"

    # The same address on the GENEVE port is accepted and listed; the group has no load
    # balancer yet, so the target reads as not in use.
    elb.register_targets(TargetGroupArn=tg_arn,
                         Targets=[{"Id": _APPLIANCE_IP, "Port": _GENEVE_PORT}])
    _until_listed(ctx, elb, tg_arn,
                  [(_APPLIANCE_IP, _GENEVE_PORT, "unused", "Target.NotInUse")])

    # The refusal holds with a registered target present, and leaves that target alone.
    again = _refusal(lambda: elb.register_targets(
        TargetGroupArn=tg_arn, Targets=[{"Id": _APPLIANCE_IP, "Port": _WRONG_PORT}]))
    assert again == want, f"the repeated wrong-port registration returned {again!r}"
    after = _rows_for(elb, tg_arn)
    assert after == [(_APPLIANCE_IP, _GENEVE_PORT, "unused", "Target.NotInUse")], (
        f"the refused registration changed the group's targets to {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
