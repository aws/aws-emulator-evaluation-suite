"""disassociate-hosted-zone-refuses-a-missing-dns-view-and-a-non-view-arn."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-hosted-zone-refuses-a-missing-dns-view-and-a-non-view-arn"
GROUP = "hosted-zone-associations"
SERVICES = ["route53globalresolver"]


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(code, message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateHostedZone from a missing DNS view is refused alike for an unknown zone and the
    caller's own zone (GR-ERR03400), and a global-resolver ARN in resourceArn is refused as a
    malformed field (GR-ERR03001); the zone reads back unchanged afterwards.

    Reference: https://docs.aws.amazon.com/route53globalresolver/latest/api/API_DisassociateHostedZone.html
    """
    # The Global Resolver control plane is served only from us-east-2.
    gr = ctx.client("route53globalresolver", region="us-east-2")
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    view_id = ctx.unique_name("dv-")
    view_arn = f"arn:{partition}:route53globalresolver::{ctx.account}:dns-view/{view_id}"

    vpc = ec2.create_vpc(
        CidrBlock="10.82.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-grd-")},
        ]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"VPC id has an unexpected shape: {vpc!r}"

    zone_name = ctx.unique_name("sim2real-grd").lower() + ".example.org"
    zone_id = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-grd-ref-"),
        VPC={"VPCRegion": ctx.region, "VPCId": vpc},
        HostedZoneConfig={"Comment": "sim2real private zone", "PrivateZone": True},
    )["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    assert re.fullmatch(r"Z[0-9A-Z]+", zone_id), f"hosted zone id has an unexpected shape: {zone_id!r}"

    unknown_zone = "Z" + ctx.unique_name("").upper().replace("-", "")[:20].rjust(20, "0")
    code = _error(lambda: r53.get_hosted_zone(Id=unknown_zone))[0]
    assert code == "NoSuchHostedZone", f"the unknown zone id is answered by Route 53 with {code!r}"

    view_refusal = (
        "ValidationException",
        "[GR-ERR03400] Unable to disassociate hosted zone. Please verify the resource ARN and your permissions.",
    )
    got = _error(lambda: gr.disassociate_hosted_zone(hostedZoneId=unknown_zone, resourceArn=view_arn))
    assert got == view_refusal, f"for a zone Route 53 does not hold, expected {view_refusal!r}, got {got!r}"
    got = _error(lambda: gr.disassociate_hosted_zone(hostedZoneId=zone_id, resourceArn=view_arn))
    assert got == view_refusal, f"for the caller's own private zone, expected {view_refusal!r}, got {got!r}"

    # The same id under a resource type other than dns-view is refused as a malformed field.
    resolver_arn = f"arn:{partition}:route53globalresolver::{ctx.account}:global-resolver/{view_id}"
    arn_refusal = (
        "ValidationException",
        "[GR-ERR03001] Unable to process request. Please verify the resource ARN and your permissions.",
    )
    try:
        gr.disassociate_hosted_zone(hostedZoneId=zone_id, resourceArn=resolver_arn)
        raise AssertionError("disassociating from a global-resolver ARN was accepted")
    except ClientError as exc:
        err = exc.response.get("Error", {})
        fields = exc.response.get("fieldList")
        got = (err.get("Code"), err.get("Message"))
    assert got == arn_refusal, f"for a global-resolver ARN, expected {arn_refusal!r}, got {got!r}"
    assert fields == [{"name": "resourceArn", "message": arn_refusal[1]}], (
        f"the refusal names the fields {fields!r}"
    )

    # Sanity read: the refused requests left the Route 53 zone as it was created.
    held = r53.get_hosted_zone(Id=zone_id)
    assert held["HostedZone"]["Config"]["PrivateZone"] is True, (
        f"the private zone reads back as {held['HostedZone']['Config']!r}"
    )
    assert [(v["VPCRegion"], v["VPCId"]) for v in held["VPCs"]] == [(ctx.region, vpc)], (
        f"after the refused disassociations the zone's VPCs read {held['VPCs']!r}"
    )
    absent = ("ResourceNotFoundException", f"[GR-ERR00309] No DnsView found with the ID: {view_id}")
    listed = _error(lambda: gr.list_hosted_zone_associations(resourceArn=view_arn))
    assert listed == absent, f"listing associations of the missing view: expected {absent!r}, got {listed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
