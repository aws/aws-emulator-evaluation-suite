"""vpc-deleted-in-ec2-is-still-disassociated-from-its-private-zone."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-deleted-in-ec2-is-still-disassociated-from-its-private-zone"
GROUP = "private-zones"
SERVICES = ["ec2", "route53"]

_SYNC_BUDGET_S = 180.0  # a private-zone association change reaches INSYNC within minutes


def _guarded(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {answer!r}")


def _vpc(ctx, ec2, cidr: str) -> str:
    out = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vpc-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )
    vpc_id = out["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(_guarded(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc_id


def _change_id(answer: dict) -> str:
    """The ChangeInfo.Id of a Route 53 change answer, checked against its documented form."""
    change_id = answer["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/[A-Z0-9]{1,32}", change_id), f"ChangeInfo.Id is {change_id!r}"
    return change_id


def _in_sync(r53, change_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change still {status!r} after {budget_s}s")
        time.sleep(2)


def _zone_vpcs(r53, zone_id: str) -> list[str]:
    return sorted(v["VPCId"] for v in r53.get_hosted_zone(Id=zone_id)["VPCs"])


def _until_vpcs(r53, zone_id: str, want: list[str], budget_s: float) -> list[str]:
    deadline = time.monotonic() + budget_s
    while True:
        got = _zone_vpcs(r53, zone_id)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the zone lists VPCs {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EC2 deletes a VPC that a private zone holds; DisassociateVPCFromHostedZone then removes it,
    leaving the live VPC as the zone's last association, which LastVPCAssociation protects.
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    region = ctx.region

    first = _vpc(ctx, ec2, "10.85.0.0/16")
    second = _vpc(ctx, ec2, "10.86.0.0/16")
    assert second != first, "two CreateVpc calls returned the same VpcId"

    created = r53.create_hosted_zone(
        Name=ctx.unique_name("sim2real-xsvc-pz-").lower() + ".test",
        CallerReference=ctx.unique_name("sim2real-xsvc-ref-"),
        HostedZoneConfig={"PrivateZone": True, "Comment": "sim2real"},
        VPC={"VPCRegion": region, "VPCId": first},
    )
    zone_id = created["HostedZone"]["Id"]
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]{1,32}", zone_id), (
        f"CreateHostedZone returned Id {zone_id!r}"
    )
    ctx.on_cleanup(_guarded(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    _in_sync(r53, _change_id(created), _SYNC_BUDGET_S)

    joined = r53.associate_vpc_with_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": region, "VPCId": second}
    )
    _in_sync(r53, _change_id(joined), _SYNC_BUDGET_S)
    both = _until_vpcs(r53, zone_id, sorted([first, second]), 60.0)
    assert both == sorted([first, second]), f"the zone lists {both!r} after the association"

    ec2.delete_vpc(VpcId=second)
    deadline = time.monotonic() + 60.0
    while True:
        try:
            ec2.describe_vpcs(VpcIds=[second])
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "InvalidVpcID.NotFound", (
                f"describing the deleted VPC gave {exc.response['Error']!r}"
            )
            break
        assert time.monotonic() < deadline, "EC2 still describes the VPC it deleted after 60s"
        time.sleep(2)

    left = r53.disassociate_vpc_from_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": region, "VPCId": second}
    )
    _in_sync(r53, _change_id(left), _SYNC_BUDGET_S)
    remaining = _until_vpcs(r53, zone_id, [first], 60.0)
    assert remaining == [first], f"after the disassociation the zone lists {remaining!r}"

    code, message = _refused(lambda: r53.disassociate_vpc_from_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": region, "VPCId": first}
    ))
    assert code == "LastVPCAssociation", f"removing the live VPC gave {code!r}: {message!r}"
    assert message == "Cannot remove last VPC association for private zone", (
        f"unexpected LastVPCAssociation message {message!r}"
    )
    after_refusal = _zone_vpcs(r53, zone_id)
    assert after_refusal == [first], f"after the refused disassociation the zone lists {after_refusal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
