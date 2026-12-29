"""vpc-association-to-a-second-service-network-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-association-to-a-second-service-network-rejected"
GROUP = "associations"
SERVICES = ["vpc-lattice"]

_MISSING = "ResourceNotFoundException"


def _until(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30.0)))


def _quiet_on_missing(fn, *codes: str):
    """A cleanup running ``fn`` that passes only when AWS says the resource is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _poll_active(ctx, lattice, assoc_id: str) -> dict:
    end = _until(ctx, 240.0)
    while True:
        body = lattice.get_service_network_vpc_association(
            serviceNetworkVpcAssociationIdentifier=assoc_id
        )
        if body["status"] == "ACTIVE":
            return body
        assert body["status"] == "CREATE_IN_PROGRESS" and time.monotonic() < end, (
            f"VPC association {assoc_id!r} stopped at {body['status']!r}"
        )
        time.sleep(2)


def _remove_association(ctx, lattice, assoc_id: str) -> None:
    """Delete the VPC association and wait until reading it is refused as not found."""
    try:
        lattice.delete_service_network_vpc_association(
            serviceNetworkVpcAssociationIdentifier=assoc_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise
    end = _until(ctx, 240.0)
    while True:
        try:
            body = lattice.get_service_network_vpc_association(
                serviceNetworkVpcAssociationIdentifier=assoc_id
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _MISSING:
                return
            raise
        assert time.monotonic() < end, f"VPC association still reads {body['status']!r}"
        time.sleep(2)


def _networks_for_vpc(lattice, vpc_id: str) -> dict[str, str]:
    """association id -> service network id, for every association the VPC holds."""
    seen: dict[str, str] = {}
    for page in lattice.get_paginator("list_service_network_vpc_associations").paginate(
        vpcIdentifier=vpc_id
    ):
        for item in page["items"]:
            seen[item["id"]] = item["serviceNetworkId"]
    return seen


def _vpcs_on_network(lattice, network_id: str) -> set[str]:
    seen: set[str] = set()
    for page in lattice.get_paginator("list_service_network_vpc_associations").paginate(
        serviceNetworkIdentifier=network_id
    ):
        seen.update(item["vpcId"] for item in page["items"])
    return seen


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
    """A VPC joins only one service network by association: a second network is refused with
    ConflictException and gains nothing, and after the first association is deleted it is accepted.

    Reference: https://docs.aws.amazon.com/vpc-lattice/latest/ug/service-networks.html
    """
    lattice = ctx.client("vpc-lattice")
    ec2 = ctx.client("ec2")
    stem = ctx.unique_name("sim2real-snvatwo-").lower()

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/24",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "Name", "Value": stem}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc_when_released(ec2, vpc_id))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r} is not a vpc- id"

    first = lattice.create_service_network(name=f"{stem}-a", tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_quiet_on_missing(
        lambda: lattice.delete_service_network(serviceNetworkIdentifier=first), _MISSING
    ))
    second = lattice.create_service_network(name=f"{stem}-b", tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_quiet_on_missing(
        lambda: lattice.delete_service_network(serviceNetworkIdentifier=second), _MISSING
    ))
    for net in (first, second):
        assert re.fullmatch(r"sn-[0-9a-z]{17}", net), f"service network id {net!r}"
    assert first != second, f"both service networks were given the id {first!r}"

    held = lattice.create_service_network_vpc_association(
        serviceNetworkIdentifier=first, vpcIdentifier=vpc_id, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda: _remove_association(ctx, lattice, held))
    assert re.fullmatch(r"snva-[0-9a-z]{17}", held), f"VPC association id {held!r}"
    _poll_active(ctx, lattice, held)

    try:
        extra = lattice.create_service_network_vpc_association(
            serviceNetworkIdentifier=second, vpcIdentifier=vpc_id, tags={"sim2real": CHECK}
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(lambda: _remove_association(ctx, lattice, extra["id"]))
        raise AssertionError(f"a second network association for one VPC was accepted: {extra!r}")
    assert code == "ConflictException", f"second association for one VPC gave {code!r}: {message!r}"
    expected = "VPC has already been associated to a service network."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    links = _networks_for_vpc(lattice, vpc_id)
    assert links == {held: first}, f"the VPC holds associations {links!r} after the refusal"
    on_second = _vpcs_on_network(lattice, second)
    assert vpc_id not in on_second, f"the refused network lists VPCs {sorted(on_second)!r}"
    count = lattice.get_service_network(serviceNetworkIdentifier=second)["numberOfAssociatedVPCs"]
    assert count == 0, f"the refused network reports {count!r} associated VPCs"

    _remove_association(ctx, lattice, held)

    moved = lattice.create_service_network_vpc_association(
        serviceNetworkIdentifier=second, vpcIdentifier=vpc_id, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda: _remove_association(ctx, lattice, moved))
    assert re.fullmatch(r"snva-[0-9a-z]{17}", moved), f"VPC association id {moved!r}"
    assert moved != held, f"the new association reused the deleted one's id {held!r}"
    settled = _poll_active(ctx, lattice, moved)
    assert settled["serviceNetworkId"] == second and settled["vpcId"] == vpc_id, (
        f"the new association joins {settled['vpcId']!r} to {settled['serviceNetworkId']!r}"
    )
    end = _until(ctx, 60.0)
    links = _networks_for_vpc(lattice, vpc_id)
    while links != {moved: second} and time.monotonic() < end:
        time.sleep(2)
        links = _networks_for_vpc(lattice, vpc_id)
    assert links == {moved: second}, f"after the move the VPC holds associations {links!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
