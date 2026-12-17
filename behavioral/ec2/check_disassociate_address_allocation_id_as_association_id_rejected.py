"""disassociate-address-allocation-id-as-association-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-address-allocation-id-as-association-id-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _address(ec2, allocation_id: str) -> dict:
    found = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    assert len(found) == 1, f"DescribeAddresses by allocation id returned {len(found)} entries"
    return found[0]


def _until(read, done, what: str, budget_s: float = 90.0):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateAddress handed the address's allocation id where the association id belongs is
    refused with InvalidAssociationID.NotFound and leaves the live association in place.
    """
    ec2 = ctx.client("ec2")
    subnet_id = ctx.network().subnet_ids[0]
    tag = [{"Key": "sim2real", "Value": CHECK}]

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id,
        Description=ctx.unique_name("sim2real-eipallocmix-"),
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": tag}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"network interface id {eni_id!r}"

    allocation_id = ec2.allocate_address(
        Domain="vpc", TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": tag}],
    )["AllocationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=allocation_id),
                             "InvalidAllocationID.NotFound"))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", allocation_id), f"allocation id {allocation_id!r}"

    association_id = ec2.associate_address(
        AllocationId=allocation_id, NetworkInterfaceId=eni_id
    )["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=association_id),
                             "InvalidAssociationID.NotFound"))
    assert re.fullmatch(r"eipassoc-[0-9a-f]{8,17}", association_id), (
        f"association id {association_id!r}"
    )
    _until(lambda: _address(ec2, allocation_id),
           lambda a: a.get("AssociationId") == association_id,
           "the address reporting its new association")

    code, message = _refusal(lambda: ec2.disassociate_address(AssociationId=allocation_id))
    assert (code, message) == (
        "InvalidAssociationID.NotFound", f"The association ID '{allocation_id}' does not exist"
    ), f"disassociating by the allocation id answered {(code, message)!r}"

    after = _address(ec2, allocation_id)
    assert after.get("AssociationId") == association_id, (
        f"after the refused call the address reports association {after.get('AssociationId')!r}"
    )
    assert after.get("NetworkInterfaceId") == eni_id, (
        f"after the refused call the address reports interface {after.get('NetworkInterfaceId')!r}"
    )
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert eni.get("Association", {}).get("AllocationId") == allocation_id, (
        f"the interface's association after the refused call is {eni.get('Association')!r}"
    )

    ec2.disassociate_address(AssociationId=association_id)
    cleared = _until(lambda: _address(ec2, allocation_id),
                     lambda a: "AssociationId" not in a,
                     "the address losing its association")
    assert "NetworkInterfaceId" not in cleared, (
        f"a disassociated address still names interface {cleared.get('NetworkInterfaceId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
