"""disassociate-address-unknown-association-id-rejected-and-live-association-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-address-unknown-association-id-rejected-and-live-association-kept"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

# Well-formed (eipassoc- and 17 hex digits) and never issued.
_GHOST = "eipassoc-00000000000000003"


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                           {"Key": "sim2real", "Value": CHECK}]}]


def _address(ec2, alloc):
    return ec2.describe_addresses(AllocationIds=[alloc])["Addresses"][0]


def _eni_association(ec2, eni):
    iface = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    return iface.get("Association")


def _until(ctx, read, done, what, cap=120.0):
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 60.0))
    end = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {budget:.0f} s")
        time.sleep(2)


def _detach_and_delete_igw(ec2, igw, vpc):
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"):
            raise
    ec2.delete_internet_gateway(InternetGatewayId=igw)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DisassociateAddress with a well-formed association id that was never issued is refused with
    InvalidAssociationID.NotFound, and the Elastic IP's live association stays until it is named.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DisassociateAddress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eipdis-")

    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tagged("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _detach_and_delete_igw(ec2, igw, vpc),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.72.1.0/24",
                               TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    eni = ec2.create_network_interface(
        SubnetId=subnet, Description="sim2real eip disassociate check",
        TagSpecifications=_tagged("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                             "InvalidNetworkInterfaceID.NotFound"))

    allocated = ec2.allocate_address(Domain="vpc", TagSpecifications=_tagged("elastic-ip", name))
    alloc, public_ip = allocated["AllocationId"], allocated["PublicIp"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=alloc),
                             "InvalidAllocationID.NotFound"))
    assert alloc.startswith("eipalloc-"), f"allocation id has prefix {alloc.split('-')[0]!r}"

    assoc = ec2.associate_address(AllocationId=alloc, NetworkInterfaceId=eni)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    assert assoc.startswith("eipassoc-") and len(assoc) == 26, (
        f"association id has {len(assoc)} chars and prefix {assoc.split('-')[0]!r}"
    )
    _until(ctx, lambda: _eni_association(ec2, eni),
           lambda a: a is not None and a.get("PublicIp") == public_ip,
           "the interface showing the Elastic IP")

    code, message = _refused(lambda: ec2.disassociate_address(AssociationId=_GHOST))
    assert (code, message) == ("InvalidAssociationID.NotFound", f"The association ID '{_GHOST}' does not exist"), (
        f"disassociating a never-issued association id answered {(code, message)!r}"
    )

    kept = _address(ec2, alloc)
    assert kept.get("AssociationId") == assoc and kept.get("NetworkInterfaceId") == eni, (
        "after the refused call the address lost its association: "
        f"association matches={kept.get('AssociationId') == assoc}, "
        f"interface matches={kept.get('NetworkInterfaceId') == eni}"
    )
    on_eni = _eni_association(ec2, eni)
    assert on_eni is not None and on_eni.get("PublicIp") == public_ip, (
        "after the refused call the interface carries "
        + ("no association" if on_eni is None else "an association to a different address")
    )

    ec2.disassociate_address(AssociationId=assoc)
    freed = _until(ctx, lambda: _address(ec2, alloc), lambda a: "AssociationId" not in a,
                   "the address dropping its association")
    assert "NetworkInterfaceId" not in freed, "the disassociated address still names an interface"
    _until(ctx, lambda: _eni_association(ec2, eni), lambda a: a is None,
           "the interface dropping the Elastic IP")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
