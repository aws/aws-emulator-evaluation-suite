"""vpc-endpoint-association-adds-endpoint-outside-firewall-mappings."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-endpoint-association-adds-endpoint-outside-firewall-mappings"
GROUP = "endpoints"
SERVICES = ["network-firewall"]

_READY_BUDGET_S = 1200
_GONE_BUDGET_S = 900


def _undo(fn, *gone_codes):
    """A cleanup that runs ``fn`` and raises unless it succeeds or answers a gone code."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_policy(nfw, arn):
    """Delete the policy, retrying while a just-deleted firewall still holds its reference."""

    def call():
        pause = 2.0
        for _ in range(10):
            try:
                nfw.delete_firewall_policy(FirewallPolicyArn=arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "InvalidOperationException":
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 40.0)
        raise AssertionError("the firewall policy was still in use after 10 delete attempts")

    return call


def _ec2_delete(fn):
    """Delete a subnet or VPC, waiting out the endpoint interfaces a deleted firewall releases."""

    def call():
        pause = 2.0
        for _ in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in ("InvalidSubnetID.NotFound", "InvalidVpcID.NotFound"):
                    return
                if code != "DependencyViolation":
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 40.0)
        raise AssertionError("the delete still hit DependencyViolation after 10 attempts")

    return call


def _until(read, done, what, budget_s):
    """Poll ``read`` with backoff until ``done(answer)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {answer!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _absent(read):
    """Wrap ``read`` so ResourceNotFoundException reads as None."""

    def call():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    return call


def _drop_associations(nfw, firewall_name):
    """Delete every endpoint association of the firewall, and wait until each is gone."""

    def call():
        try:
            arn = nfw.describe_firewall(FirewallName=firewall_name)["Firewall"]["FirewallArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        held = []
        for page in nfw.get_paginator("list_vpc_endpoint_associations").paginate(FirewallArn=arn):
            held += [a["VpcEndpointAssociationArn"] for a in page.get("VpcEndpointAssociations", [])]
        for assoc in held:
            _undo(lambda a=assoc: nfw.delete_vpc_endpoint_association(VpcEndpointAssociationArn=a),
                  "ResourceNotFoundException")()
        for assoc in held:
            _until(_absent(lambda a=assoc: nfw.describe_vpc_endpoint_association(
                VpcEndpointAssociationArn=a)), lambda r: r is None,
                "endpoint association deletion", _GONE_BUDGET_S)

    return call


def _remove_firewall(nfw, name):
    """Delete the firewall and wait until DescribeFirewall answers ResourceNotFoundException."""

    def call():
        try:
            nfw.delete_firewall(FirewallName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _until(_absent(lambda: nfw.describe_firewall(FirewallName=name)), lambda r: r is None,
               "firewall deletion", _GONE_BUDGET_S)

    return call


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC endpoint association adds its own firewall endpoint in another subnet of the zone,
    outside the firewall's subnet mappings, and deleting it leaves the firewall's endpoint as it was.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_CreateVpcEndpointAssociation.html
    """
    nfw = ctx.client("network-firewall")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vea-")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    ec2_labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    wait_s = max(60.0, min(_READY_BUDGET_S, (left - 900) / 2))

    vpc_id = ec2.create_vpc(
        CidrBlock="10.75.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_ec2_delete(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc answered VPC id {vpc_id!r}"
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"][0]["ZoneName"]
    subnet_ids = []
    for cidr in ("10.75.1.0/24", "10.75.2.0/24"):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_labels}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_ec2_delete(lambda s=sid: ec2.delete_subnet(SubnetId=s)))
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), f"CreateSubnet answered subnet id {sid!r}"
        subnet_ids.append(sid)
    mapped_subnet, extra_subnet = subnet_ids

    policy = nfw.create_firewall_policy(
        FirewallPolicyName=f"{name}-policy",
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        },
        Tags=labels,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(_drop_policy(nfw, policy))
    assert re.fullmatch(rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"firewall-policy/{re.escape(name)}-policy", policy), (
        f"policy ARN {policy!r} does not name this Region, account and policy"
    )

    ctx.on_cleanup(_remove_firewall(nfw, name))
    firewall_arn = nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy, VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": mapped_subnet}], DeleteProtection=False, Tags=labels,
    )["Firewall"]["FirewallArn"]
    ctx.on_cleanup(_drop_associations(nfw, name))
    assert re.fullmatch(rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"firewall/{re.escape(name)}", firewall_arn), (
        f"firewall ARN {firewall_arn!r} does not name this Region, account and firewall"
    )

    def firewall_ready(seen):
        status = seen["FirewallStatus"]
        attachment = status.get("SyncStates", {}).get(zone, {}).get("Attachment", {})
        return status["Status"] == "READY" and attachment.get("Status") == "READY"

    first = _until(lambda: nfw.describe_firewall(FirewallArn=firewall_arn), firewall_ready,
                   "firewall READY", wait_s)
    own_endpoint = first["FirewallStatus"]["SyncStates"][zone]["Attachment"]["EndpointId"]
    assert re.fullmatch(r"vpce-[0-9a-f]+", own_endpoint), f"firewall endpoint id {own_endpoint!r}"

    made = nfw.create_vpc_endpoint_association(
        FirewallArn=firewall_arn, VpcId=vpc_id, SubnetMapping={"SubnetId": extra_subnet},
        Description=f"{name} extra endpoint", Tags=labels,
    )["VpcEndpointAssociation"]
    assoc_arn = made["VpcEndpointAssociationArn"]
    assert re.fullmatch(rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                        r"vpc-endpoint-association/.+", assoc_arn), (
        f"association ARN {assoc_arn!r} does not name this Region and account"
    )
    assert made["FirewallArn"] == firewall_arn and made["SubnetMapping"]["SubnetId"] == extra_subnet, (
        "CreateVpcEndpointAssociation did not echo the firewall and subnet it was given"
    )

    def assoc_ready(seen):
        status = seen["VpcEndpointAssociationStatus"]
        attachment = status.get("AssociationSyncState", {}).get(zone, {}).get("Attachment", {})
        return status["Status"] == "READY" and attachment.get("Status") == "READY"

    assoc = _until(lambda: nfw.describe_vpc_endpoint_association(VpcEndpointAssociationArn=assoc_arn),
                   assoc_ready, "endpoint association READY", wait_s)
    states = assoc["VpcEndpointAssociationStatus"]["AssociationSyncState"]
    assert sorted(states) == [zone], f"the association reports zones {sorted(states)!r}, expected [{zone!r}]"
    attached = states[zone]["Attachment"]
    assert attached["SubnetId"] == extra_subnet, "the association's endpoint is not in its own subnet"
    assoc_endpoint = attached["EndpointId"]
    assert re.fullmatch(r"vpce-[0-9a-f]+", assoc_endpoint), f"association endpoint id {assoc_endpoint!r}"
    assert assoc_endpoint != own_endpoint, "the association reused the firewall's own endpoint"

    def listed():
        arns = []
        for page in nfw.get_paginator("list_vpc_endpoint_associations").paginate(
                FirewallArn=firewall_arn):
            arns += [a["VpcEndpointAssociationArn"] for a in page.get("VpcEndpointAssociations", [])]
        return arns

    _until(listed, lambda arns: arns == [assoc_arn],
           "ListVpcEndpointAssociations naming exactly the one association", wait_s)

    during = nfw.describe_firewall(FirewallArn=firewall_arn)
    mapped = [m["SubnetId"] for m in during["Firewall"]["SubnetMappings"]]
    assert mapped == [mapped_subnet], f"the firewall's subnet mappings now hold {len(mapped)} subnets"
    synced = during["FirewallStatus"]["SyncStates"]
    assert sorted(synced) == [zone], f"firewall sync states cover zones {sorted(synced)!r}"
    assert synced[zone]["Attachment"]["SubnetId"] == mapped_subnet, (
        "the firewall's own attachment moved off its mapped subnet"
    )
    assert synced[zone]["Attachment"]["EndpointId"] == own_endpoint, (
        "the firewall's own endpoint changed when the association was added"
    )

    nfw.delete_vpc_endpoint_association(VpcEndpointAssociationArn=assoc_arn)
    _until(_absent(lambda: nfw.describe_vpc_endpoint_association(VpcEndpointAssociationArn=assoc_arn)),
           lambda r: r is None, "endpoint association deletion", wait_s)

    final = nfw.describe_firewall(FirewallArn=firewall_arn)
    kept = final["FirewallStatus"]["SyncStates"][zone]["Attachment"]
    assert (kept["EndpointId"], kept["Status"]) == (own_endpoint, "READY"), (
        f"after the association was deleted the firewall endpoint reads status {kept['Status']!r}"
        f" and {'the same' if kept['EndpointId'] == own_endpoint else 'another'} endpoint id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
