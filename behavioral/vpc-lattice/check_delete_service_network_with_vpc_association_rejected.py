"""delete-service-network-with-vpc-association-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-service-network-with-vpc-association-rejected"
GROUP = "associations"
SERVICES = ["vpc-lattice"]

_GONE = "ResourceNotFoundException"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _swallow_missing(fn, *missing: str):
    """A cleanup that runs ``fn`` and returns quietly only on the resource's not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30.0)))


def _await_status(ctx, read, want: str, cap: float = 240.0) -> dict:
    """Re-read until the status is ``want``; any other settled status fails at once."""
    end = _deadline(ctx, cap)
    while True:
        body = read()
        status = body.get("status")
        if status == want:
            return body
        assert status.endswith("_IN_PROGRESS") and time.monotonic() < end, (
            f"status settled at {status!r} instead of {want!r}"
        )
        time.sleep(2)


def _await_missing(ctx, read, message: str, cap: float = 240.0) -> None:
    """Re-read until ``read`` is refused as not found with exactly ``message``."""
    end = _deadline(ctx, cap)
    while True:
        try:
            body = read()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            said = exc.response["Error"].get("Message", "")
            assert code == _GONE, f"reading a deleted resource gave {code!r}: {said!r}"
            assert said == message, f"not-found message was {said!r}, expected {message!r}"
            return
        assert time.monotonic() < end, f"resource still readable, status {body.get('status')!r}"
        time.sleep(2)


def _drop_vpc_link(ctx, lattice, link_id: str) -> None:
    try:
        lattice.delete_service_network_vpc_association(
            serviceNetworkVpcAssociationIdentifier=link_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    _await_missing(
        ctx,
        lambda: lattice.get_service_network_vpc_association(
            serviceNetworkVpcAssociationIdentifier=link_id
        ),
        f"Association {link_id} cannot be found.",
    )


def _links_of_network(lattice, network_id: str) -> set[str]:
    found: set[str] = set()
    pages = lattice.get_paginator("list_service_network_vpc_associations").paginate(
        serviceNetworkIdentifier=network_id
    )
    for page in pages:
        found.update(item["id"] for item in page["items"])
    return found


def _delete_vpc_when_released(ec2, vpc_id: str) -> None:
    """Delete the VPC, backing off while VPC Lattice still holds it after the association is gone."""
    for attempt in range(10):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "concern:negative-classes", "cap:c1", "plane:control")
def run(ctx) -> None:
    """A service network that a VPC is associated with cannot be deleted: ConflictException, and the
    network and the association both survive; once the association is gone the same delete succeeds.

    Reference: https://docs.aws.amazon.com/vpc-lattice/latest/ug/delete-service-network.html
    """
    lattice = ctx.client("vpc-lattice")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-snvadel-").lower()

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/24",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc_when_released(ec2, vpc_id))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r} is not a vpc- id"

    network = lattice.create_service_network(name=label, tags={"sim2real": CHECK})
    net_id = network["id"]
    ctx.on_cleanup(_swallow_missing(
        lambda: lattice.delete_service_network(serviceNetworkIdentifier=net_id), _GONE
    ))
    assert re.fullmatch(r"sn-[0-9a-z]{17}", net_id), f"service network id {net_id!r}"
    arn_form = rf"arn:[a-z0-9-]+:vpc-lattice:{ctx.region}:{ctx.account}:servicenetwork/{net_id}"
    assert re.fullmatch(arn_form, network["arn"]), f"service network ARN {network['arn']!r}"

    link = lattice.create_service_network_vpc_association(
        serviceNetworkIdentifier=net_id, vpcIdentifier=vpc_id, tags={"sim2real": CHECK}
    )
    link_id = link["id"]
    ctx.on_cleanup(lambda: _drop_vpc_link(ctx, lattice, link_id))
    assert re.fullmatch(r"snva-[0-9a-z]{17}", link_id), f"VPC association id {link_id!r}"

    active = _await_status(
        ctx,
        lambda: lattice.get_service_network_vpc_association(
            serviceNetworkVpcAssociationIdentifier=link_id
        ),
        "ACTIVE",
    )
    assert active["vpcId"] == vpc_id and active["serviceNetworkId"] == net_id, (
        f"association joins vpc {active['vpcId']!r} to network {active['serviceNetworkId']!r}"
    )

    code, message = _refusal(
        lambda: lattice.delete_service_network(serviceNetworkIdentifier=net_id)
    )
    assert code == "ConflictException", f"deleting an associated network gave {code!r}: {message!r}"
    expected = f"ServiceNetwork {net_id} has VPC(s) associated"
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    survivor = lattice.get_service_network(serviceNetworkIdentifier=net_id)
    assert survivor["arn"] == network["arn"], f"network read back as {survivor['arn']!r}"
    assert survivor["numberOfAssociatedVPCs"] == 1, (
        f"network reports {survivor['numberOfAssociatedVPCs']!r} associated VPCs after the refusal"
    )
    links = _links_of_network(lattice, net_id)
    assert links == {link_id}, f"network lists VPC associations {sorted(links)!r} after the refusal"

    _drop_vpc_link(ctx, lattice, link_id)

    lattice.delete_service_network(serviceNetworkIdentifier=net_id)
    _await_missing(
        ctx,
        lambda: lattice.get_service_network(serviceNetworkIdentifier=net_id),
        f"ServiceNetwork {net_id} cannot be found.",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
