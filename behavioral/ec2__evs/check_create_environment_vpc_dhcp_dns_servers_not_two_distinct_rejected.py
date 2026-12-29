"""create-environment-vpc-dhcp-dns-servers-not-two-distinct-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-vpc-dhcp-dns-servers-not-two-distinct-rejected"
GROUP = "errors"
SERVICES = ["ec2", "evs"]

# Never created: every request names it, so CreateEnvironment is refused for it whatever else holds.
_ABSENT_SUBNET = "subnet-0f1e2d3c4b5a69788"
_PREFIX = "Request validation failure: "


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment requires the VPC's DHCP options to list exactly two distinct DNS servers:
    one, three, or the same address twice are each refused with the domain-name-servers clause for
    that set, and two distinct addresses draw no DHCP clause.

    Reference: https://docs.aws.amazon.com/evs/latest/userguide/plan-network-supported.html
    """
    ec2 = ctx.client("ec2")
    evs = ctx.client("evs")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned a malformed VpcId {vpc_id!r}"
    absent_subnet_clause = (
        f"At least one of the provided subnet [{_ABSENT_SUBNET}] are not valid or do not exist. "
        f"Please verify the subnets exist and are valid."
    )

    refused_lists = {
        "one server": ["10.63.8.30"],
        "three servers": ["10.63.8.30", "10.63.8.31", "10.63.8.32"],
        "one server twice": ["10.63.8.30", "10.63.8.30"],
    }
    tried = []
    for label, servers in refused_lists.items():
        set_id = _dhcp_set(ctx, ec2, marker, [
            {"Key": "domain-name", "Values": ["mgmt.example.internal"]},
            {"Key": "domain-name-servers", "Values": servers},
            {"Key": "ntp-servers", "Values": ["169.254.169.123"]},
        ])
        _use_dhcp_set(ctx, ec2, vpc_id, set_id)
        dns_clause = (
            f"The DHCP Options with id {set_id} (attached to VPC {vpc_id}) has invalid "
            f"configuration for domain-name-servers - please provide two distinct servers with "
            f"valid IPv4 addresses or 'AmazonProvidedDNS'."
        )
        tried.append(ctx.unique_name("sim2real-xsvc-evs-"))
        tail = f"{absent_subnet_clause} | {dns_clause}"
        code, message = _refused_until(ctx, evs, tail, vpc_id, tried[-1])
        _expect_refusal(code, message, tail)

    distinct = _dhcp_set(ctx, ec2, marker, [
        {"Key": "domain-name", "Values": ["mgmt.example.internal"]},
        {"Key": "domain-name-servers", "Values": ["10.63.8.30", "10.63.8.31"]},
        {"Key": "ntp-servers", "Values": ["169.254.169.123"]},
    ])
    _use_dhcp_set(ctx, ec2, vpc_id, distinct)
    attached = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["DhcpOptionsId"]
    assert attached == distinct, f"expected the VPC to carry the two-server set, got {attached!r}"

    settled = ctx.unique_name("sim2real-xsvc-evs-")
    code, message = _refused_until(ctx, evs, absent_subnet_clause, vpc_id, settled)
    _expect_refusal(code, message, absent_subnet_clause)
    assert "DHCP Options" not in message, (
        f"a DHCP options set EVS accepts must draw no DHCP clause, got {message!r}"
    )

    names = _environment_names(evs)
    leaked = sorted(names & set(tried + [settled]))
    assert not leaked, f"a refused CreateEnvironment must leave no environment, found {leaked!r}"


# ===== helpers =====

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _dhcp_set(ctx, ec2, marker, configurations) -> str:
    """Create a DHCP options set and register its delete."""
    set_id = ec2.create_dhcp_options(
        DhcpConfigurations=configurations,
        TagSpecifications=[{"ResourceType": "dhcp-options", "Tags": marker}],
    )["DhcpOptions"]["DhcpOptionsId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_dhcp_options(DhcpOptionsId=set_id), "InvalidDhcpOptionID.NotFound"
    ))
    assert re.fullmatch(r"dopt-[0-9a-f]{8,17}", set_id), (
        f"CreateDhcpOptions returned a malformed DhcpOptionsId {set_id!r}"
    )
    return set_id


def _use_dhcp_set(ctx, ec2, vpc_id: str, set_id: str) -> None:
    """Attach a set to the VPC; the cleanup moves the VPC back to the default set first."""
    ec2.associate_dhcp_options(DhcpOptionsId=set_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.associate_dhcp_options(DhcpOptionsId="default", VpcId=vpc_id),
        "InvalidVpcID.NotFound",
    ))


def _vlans(octets: str) -> dict:
    roles = ["vmkManagement", "vmManagement", "vMotion", "vSan", "vTep", "edgeVTep",
             "nsxUplink", "hcx", "expansionVlan1", "expansionVlan2"]
    return {role: {"cidr": f"{octets}.{16 * n}/28"} for n, role in enumerate(roles)}


def _refused(ctx, evs, vpc_id: str, name: str):
    """(code, message) of a CreateEnvironment that must be refused."""
    try:
        made = evs.create_environment(
            environmentName=name,
            vpcId=vpc_id,
            serviceAccessSubnetId=_ABSENT_SUBNET,
            vcfVersion="SELF_DEPLOYED",
            termsAccepted=True,
            initialVlans=_vlans("10.63.4"),
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    env_id = made["environment"]["environmentId"]
    ctx.on_cleanup(_teardown(
        lambda: evs.delete_environment(environmentId=env_id), "ResourceNotFoundException"
    ))
    raise AssertionError(f"CreateEnvironment naming a subnet that does not exist was accepted: {made!r}")


def _expect_refusal(code: str, message: str, tail: str) -> None:
    """The refusal is a ValidationException whose message opens with the validation prefix and
    closes with ``tail``, the ' | '-joined clauses for the network inputs, in the order AWS lists them."""
    assert code == "ValidationException", f"expected ValidationException, got {code!r}: {message!r}"
    assert message.startswith(_PREFIX) and message.endswith(tail), (
        f"expected a message opening {_PREFIX!r} and closing {tail!r}, got {message!r}"
    )


def _refused_until(ctx, evs, tail: str, *args):
    """Repeat the refused request (at most five times) until its message closes with ``tail``,
    the clauses for the VPC's current EC2 state."""
    code, message = None, ""
    for _ in range(5):
        code, message = _refused(ctx, evs, *args)
        if message.endswith(tail):
            break
        time.sleep(2)
    return code, message


def _environment_names(evs) -> set:
    names, token = set(), None
    while True:
        page = evs.list_environments(**({"nextToken": token} if token else {}))
        names.update(e.get("environmentName") for e in page.get("environmentSummaries", []))
        token = page.get("nextToken")
        if not token:
            return names


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
