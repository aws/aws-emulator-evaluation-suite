"""associate-hosted-zone-refuses-an-unknown-zone-ahead-of-an-unknown-dns-view."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-hosted-zone-refuses-an-unknown-zone-ahead-of-an-unknown-dns-view"
GROUP = "hosted-zone-associations"
SERVICES = ["route53globalresolver"]

VIEW_REFUSAL = (
    "ValidationException",
    "[GR-ERR03102] Unable to associate hosted zone. Please verify the resource ARN and your permissions.",
)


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


def _refusal(gr, zone_id, view_arn, name):
    """(code, message) of the refused association; an accepted one is undone, then fails."""
    try:
        made = gr.associate_hosted_zone(hostedZoneId=zone_id, resourceArn=view_arn, name=name)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    gr.disassociate_hosted_zone(hostedZoneId=zone_id, resourceArn=view_arn)
    raise AssertionError(f"the association to a DNS view that does not exist was accepted: {made!r}")


def _error(fn):
    """(code, message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_answer_differs(gr, zone_id, view_arn, name, unwanted, budget_s):
    """Re-send the association until its refusal is no longer ``unwanted``; Route 53 zone
    visibility to the resolver is eventually consistent."""
    deadline = time.monotonic() + budget_s
    got = _refusal(gr, zone_id, view_arn, name)
    attempts = 1
    while got == unwanted and attempts < 20:
        if time.monotonic() > deadline:
            break
        time.sleep(2)
        got = _refusal(gr, zone_id, view_arn, name)
        attempts += 1
    return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateHostedZone answers a zone Route 53 does not hold as not found, refuses the caller's
    own existing zone with a missing DNS view, and answers not found again once that zone is deleted.

    Reference: https://docs.aws.amazon.com/route53globalresolver/latest/api/API_AssociateHostedZone.html
    """
    # The Global Resolver control plane is served only from us-east-2.
    gr = ctx.client("route53globalresolver", region="us-east-2")
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(10.0, min(60.0, (left - 60.0) / 3))

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    view_id = ctx.unique_name("dv-")
    view_arn = f"arn:{partition}:route53globalresolver::{ctx.account}:dns-view/{view_id}"
    link_name = ctx.unique_name("sim2real-link-")

    vpc = ec2.create_vpc(
        CidrBlock="10.81.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-grz-")},
        ]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"VPC id has an unexpected shape: {vpc!r}"

    zone_name = ctx.unique_name("sim2real-grz").lower() + ".example.com"
    zone = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-grz-ref-"),
        VPC={"VPCRegion": ctx.region, "VPCId": vpc},
        HostedZoneConfig={"Comment": "sim2real private zone", "PrivateZone": True},
    )["HostedZone"]
    zone_id = zone["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    assert re.fullmatch(r"Z[0-9A-Z]+", zone_id), f"hosted zone id has an unexpected shape: {zone_id!r}"

    held = r53.get_hosted_zone(Id=zone_id)
    assert held["HostedZone"]["Config"]["PrivateZone"] is True, (
        f"the zone created as private reads back as {held['HostedZone']['Config']!r}"
    )
    assert [v["VPCId"] for v in held["VPCs"]] == [vpc], f"zone VPCs read {held['VPCs']!r}"

    # An id of the same form that Route 53 does not hold.
    unknown_zone = "Z" + ctx.unique_name("").upper().replace("-", "")[:20].rjust(20, "0")
    code = _error(lambda: r53.get_hosted_zone(Id=unknown_zone))[0]
    assert code == "NoSuchHostedZone", f"the unknown zone id is answered by Route 53 with {code!r}"

    zone_missing = ("ResourceNotFoundException", f"[GR-ERR03600] Hosted zone not found: {unknown_zone}")
    got = _refusal(gr, unknown_zone, view_arn, link_name)
    assert got == zone_missing, f"for a zone Route 53 does not hold, expected {zone_missing!r}, got {got!r}"

    own_zone_missing = ("ResourceNotFoundException", f"[GR-ERR03600] Hosted zone not found: {zone_id}")
    got = _until_answer_differs(gr, zone_id, view_arn, link_name, own_zone_missing, wait_s)
    assert got == VIEW_REFUSAL, (
        f"for the caller's own private zone and a missing DNS view, expected {VIEW_REFUSAL!r}, got {got!r}"
    )

    absent = ("ResourceNotFoundException", f"[GR-ERR00309] No DnsView found with the ID: {view_id}")
    listed = _error(lambda: gr.list_hosted_zone_associations(resourceArn=view_arn))
    assert listed == absent, f"listing associations of the missing view: expected {absent!r}, got {listed!r}"

    r53.delete_hosted_zone(Id=zone_id)
    got = _until_answer_differs(gr, zone_id, view_arn, link_name, VIEW_REFUSAL, wait_s)
    assert got == own_zone_missing, (
        f"after the zone is deleted, expected {own_zone_missing!r}, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
