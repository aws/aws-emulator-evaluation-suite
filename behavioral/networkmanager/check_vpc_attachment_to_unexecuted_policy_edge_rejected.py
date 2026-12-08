"""vpc-attachment-to-unexecuted-policy-edge-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-attachment-to-unexecuted-policy-edge-rejected"
GROUP = "attachments"
SERVICES = ["networkmanager"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(value)``, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 120)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached its condition; last read {value!r}")
        time.sleep(2)


def _gone(read, not_found: str) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return True
        raise
    return False


def _delete_core_network(ctx, nm, core_id: str) -> None:
    """Delete the core network and wait until it reads not found, so its global network can go."""
    try:
        nm.delete_core_network(CoreNetworkId=core_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(
        ctx,
        lambda: _gone(lambda: nm.get_core_network(CoreNetworkId=core_id), "ResourceNotFoundException"),
        bool,
        "core network deletion",
        floor_s=240.0,
    )


def _delete_attachment(ctx, nm, attachment_id: str) -> None:
    """Delete an attachment a target wrongly created and wait until it is gone."""
    nm.delete_attachment(AttachmentId=attachment_id)
    _wait(
        ctx,
        lambda: _gone(lambda: nm.get_vpc_attachment(AttachmentId=attachment_id), "ResourceNotFoundException"),
        bool,
        "deletion of a wrongly created attachment",
        floor_s=240.0,
    )


def _attachments(nm, core_id: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"CoreNetworkId": core_id}
        if token:
            kwargs["NextToken"] = token
        page = nm.list_attachments(**kwargs)
        found.extend(page["Attachments"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC attachment to a core network edge that an unexecuted policy only plans is refused,
    no attachment appears on the core network and no interface lands in the subnet.

    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-create-attachment.html
    """
    nm = ctx.client("networkmanager")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-nm-unexec-")
    nm_tags = [{"Key": "sim2real", "Value": label}]
    ec2_tags = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]

    gn = nm.create_global_network(Description=label, Tags=nm_tags)["GlobalNetwork"]
    gn_id = gn["GlobalNetworkId"]
    ctx.on_cleanup(
        _teardown(lambda g=gn_id: nm.delete_global_network(GlobalNetworkId=g), "ResourceNotFoundException")
    )
    assert gn_id.startswith("global-network-"), f"global network id has shape {gn_id[:15]!r}"

    core = nm.create_core_network(GlobalNetworkId=gn_id, Description=label, Tags=nm_tags)["CoreNetwork"]
    core_id = core["CoreNetworkId"]
    ctx.on_cleanup(lambda c=core_id: _delete_core_network(ctx, nm, c))
    assert core_id.startswith("core-network-"), f"core network id has shape {core_id[:13]!r}"
    _wait(
        ctx,
        lambda: nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]["State"],
        lambda s: s == "AVAILABLE",
        "core network state",
    )

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_tags}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"vpc id has shape {vpc_id[:4]!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available availability zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.71.0.0/28",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id has shape {subnet_id[:7]!r}"

    policy = {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64512-64520"],
            "edge-locations": [{"location": ctx.region}],
        },
        "segments": [{"name": "spoke", "require-attachment-acceptance": False}],
    }
    put = nm.put_core_network_policy(CoreNetworkId=core_id, PolicyDocument=json.dumps(policy))
    version = put["CoreNetworkPolicy"]["PolicyVersionId"]
    assert version == 1, f"the first policy of a new core network got version {version!r}"
    state = _wait(
        ctx,
        lambda: nm.get_core_network_policy(CoreNetworkId=core_id, PolicyVersionId=version)[
            "CoreNetworkPolicy"
        ]["ChangeSetState"],
        lambda s: s in ("READY_TO_EXECUTE", "FAILED_GENERATION"),
        "policy change set generation",
    )
    assert state == "READY_TO_EXECUTE", f"the policy's change set ended {state!r}, not READY_TO_EXECUTE"

    changes = nm.get_core_network_change_set(CoreNetworkId=core_id, PolicyVersionId=version)[
        "CoreNetworkChanges"
    ]
    planned_edges = [
        c.get("NewValues", {}).get("EdgeLocations")
        for c in changes
        if (c["Type"], c["Action"]) == ("CORE_NETWORK_EDGE", "ADD")
    ]
    assert planned_edges == [[ctx.region]], (
        f"the unexecuted change set plans edge additions {planned_edges!r}, expected one for this region"
    )
    edges = nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"].get("Edges", [])
    assert edges == [], f"a core network whose policy never ran reports edges {edges!r}"

    vpc_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc/{vpc_id}"
    subnet_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:subnet/{subnet_id}"

    def _attach():
        made = nm.create_vpc_attachment(
            CoreNetworkId=core_id, VpcArn=vpc_arn, SubnetArns=[subnet_arn], Tags=nm_tags
        )
        att = made["VpcAttachment"]["Attachment"]["AttachmentId"]
        ctx.on_cleanup(lambda a=att: _delete_attachment(ctx, nm, a))
        return made

    got = _refusal(_attach)
    assert got == ("ValidationException", "A live policy was not found"), (
        f"attaching to a core network with no executed policy gave {got!r}"
    )

    listed = _attachments(nm, core_id)
    assert listed == [], f"the refused attachment still appears on the core network: {listed!r}"
    enis = ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]
    assert enis == [], f"{len(enis)} network interface(s) appeared in the subnet after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
