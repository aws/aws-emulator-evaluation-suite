"""associate-vpc-deleted-in-ec2-with-private-zone-rejected."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-vpc-deleted-in-ec2-with-private-zone-rejected"
GROUP = "vpc-association"
SERVICES = ["ec2", "route53"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the association to be refused, it returned {result!r}")


def _dns_vpc(ctx, ec2, cidr: str, label: str) -> str:
    """A VPC with DNS support and hostnames on, as a private zone needs."""
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [
                {"Key": "Name", "Value": ctx.unique_name(f"sim2real-xsvc-{label}-")},
                {"Key": "sim2real", "Value": CHECK},
            ],
        }],
    )["Vpc"]["VpcId"]
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(
        _teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id


def _wait_insync(r53, change_id: str) -> None:
    """Poll a Route 53 change until it is INSYNC."""
    deadline = time.monotonic() + 180
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change still {status!r} after 180 s")
        time.sleep(2)


def _zone_vpcs(r53, zone_id: str) -> set:
    """The (region, VPC id) pairs GetHostedZone lists for the zone."""
    vpcs = r53.get_hosted_zone(Id=zone_id).get("VPCs", [])
    return {(v["VPCRegion"], v["VPCId"]) for v in vpcs}


def _zones_for_vpc(r53, vpc_id: str, region: str) -> list:
    """Hosted zone ids ListHostedZonesByVPC reports for the VPC."""
    resp = r53.list_hosted_zones_by_vpc(VPCId=vpc_id, VPCRegion=region)
    return [z["HostedZoneId"] for z in resp["HostedZoneSummaries"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AssociateVPCWithHostedZone resolves the VPC through EC2: a VPC deleted in EC2 is refused
    with NotAuthorizedException naming its VPC ARN and the zone keeps its one association, while
    the same caller then associates a live twin VPC and the zone lists it.
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    home = _dns_vpc(ctx, ec2, "10.83.0.0/16", "home")
    twin = _dns_vpc(ctx, ec2, "10.84.0.0/16", "twin")
    doomed = _dns_vpc(ctx, ec2, "10.85.0.0/16", "doomed")

    zone_name = f"{ctx.unique_name('sim2real-xsvc-')}.example.com."
    created = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=str(uuid.uuid4()),
        VPC={"VPCRegion": ctx.region, "VPCId": home},
        HostedZoneConfig={"Comment": "sim2real-xsvc", "PrivateZone": True},
    )
    zone_path = created["HostedZone"]["Id"]
    zone_id = zone_path.split("/")[-1]
    ctx.on_cleanup(
        _teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone")
    )
    assert zone_path.startswith("/hostedzone/"), f"CreateHostedZone returned Id {zone_path!r}"
    assert re.fullmatch(r"Z[0-9A-Z]+", zone_id), f"the hosted zone id is {zone_id!r}"
    _wait_insync(r53, created["ChangeInfo"]["Id"])
    assert _zone_vpcs(r53, zone_id) == {(ctx.region, home)}, (
        f"the new zone lists {len(_zone_vpcs(r53, zone_id))} VPC association(s), expected one"
    )

    ec2.delete_vpc(VpcId=doomed)
    try:
        ec2.describe_vpcs(VpcIds=[doomed])
        raise AssertionError("DescribeVpcs still returns the VPC after DeleteVpc")
    except ClientError as exc:
        gone = exc.response["Error"]["Code"]
    assert gone == "InvalidVpcID.NotFound", f"DescribeVpcs of the deleted VPC gave {gone!r}"

    code, message = _refusal(lambda: r53.associate_vpc_with_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": ctx.region, "VPCId": doomed}
    ))
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    vpc_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{doomed}"
    expected = (
        f"User: {caller} is not authorized to perform: route53:AssociateVPCWithHostedZone "
        f"on resource: {vpc_arn}"
    )
    assert (code, message) == ("NotAuthorizedException", expected), (
        f"a VPC deleted in EC2 gave {code!r}: {message!r}, expected NotAuthorizedException: "
        f"{expected!r}"
    )
    assert _zone_vpcs(r53, zone_id) == {(ctx.region, home)}, (
        "the refused association changed the zone's VPC list"
    )

    change = r53.associate_vpc_with_hosted_zone(
        HostedZoneId=zone_id, VPC={"VPCRegion": ctx.region, "VPCId": twin}
    )
    ctx.on_cleanup(_teardown(
        lambda z=zone_id, v=twin: r53.disassociate_vpc_from_hosted_zone(
            HostedZoneId=z, VPC={"VPCRegion": ctx.region, "VPCId": v}
        ),
        "NoSuchHostedZone", "VPCAssociationNotFound",
    ))
    _wait_insync(r53, change["ChangeInfo"]["Id"])
    assert _zone_vpcs(r53, zone_id) == {(ctx.region, home), (ctx.region, twin)}, (
        f"after the live twin joined the zone lists "
        f"{len(_zone_vpcs(r53, zone_id))} association(s), expected two"
    )
    assert _zones_for_vpc(r53, twin, ctx.region) == [zone_id], (
        "ListHostedZonesByVPC does not list exactly the zone for the live twin VPC"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
