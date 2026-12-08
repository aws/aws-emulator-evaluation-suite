"""license-endpoint-lists-while-ready-and-is-gone-after-delete."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "license-endpoint-lists-while-ready-and-is-gone-after-delete"
GROUP = "license-endpoints"
SERVICES = ["deadline"]

_BUDGET_S = 900
_ID = re.compile(r"^le-[0-9a-f]{32}$")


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


def _wait_s(ctx, floor: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor, (left if left is not None else _BUDGET_S) - 120.0)


def _settled(dl, endpoint_id: str, budget_s: float) -> dict:
    """GetLicenseEndpoint once it has left CREATE_IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = dl.get_license_endpoint(licenseEndpointId=endpoint_id)
        if got["status"] != "CREATE_IN_PROGRESS" or time.monotonic() > deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _gone(dl, endpoint_id: str, budget_s: float) -> bool:
    """True once GetLicenseEndpoint answers ResourceNotFoundException within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            dl.get_license_endpoint(licenseEndpointId=endpoint_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        if time.monotonic() > deadline:
            return False
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _listed(dl) -> dict:
    found = {}
    for page in dl.get_paginator("list_license_endpoints").paginate():
        for item in page["licenseEndpoints"]:
            found[item["licenseEndpointId"]] = item
    return found


def _enis_released(ec2, subnet_id: str, budget_s: float) -> None:
    """Wait until no network interface remains in ``subnet_id``; raise naming any that stays."""
    deadline = time.monotonic() + budget_s
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(enis)} network interface(s) still in the subnet, statuses "
                f"{sorted(e['Status'] for e in enis)!r}; the network is left in place"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A license endpoint in a VPC reaches READY echoing its VPC, subnet and security group and is
    listed; after DeleteLicenseEndpoint it is neither readable nor listed, and a repeat delete is
    accepted.
    """
    dl = ctx.client("deadline")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-le-")
    ec2_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    state = {"endpoint_gone": True, "endpoint_id": None}

    def _network_guard(what: str) -> None:
        if not state["endpoint_gone"]:
            raise AssertionError(
                f"license endpoint {state['endpoint_id']!r} not confirmed deleted; {what} is left"
            )

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_tags}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        lambda v=vpc_id: (_network_guard(f"VPC {v}"), ec2.delete_vpc(VpcId=v))
    )
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, f"no available Availability Zone in {ctx.region!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.91.0.0/26",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_tags}],
    )["Subnet"]["SubnetId"]

    def _delete_subnet(s=subnet_id) -> None:
        _network_guard(f"subnet {s}")
        _enis_released(ec2, s, 120.0)
        ec2.delete_subnet(SubnetId=s)

    ctx.on_cleanup(_delete_subnet)
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="license endpoint access from its own subnet",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": ec2_tags}],
    )["GroupId"]

    def _delete_sg(g=sg_id) -> None:
        _network_guard(f"security group {g}")
        _enis_released(ec2, subnet_id, 120.0)
        ec2.delete_security_group(GroupId=g)

    ctx.on_cleanup(_delete_sg)

    token = str(uuid.uuid4())
    created = dl.create_license_endpoint(
        clientToken=token,
        vpcId=vpc_id,
        subnetIds=[subnet_id],
        securityGroupIds=[sg_id],
        tags={"sim2real": CHECK},
    )
    endpoint_id = created["licenseEndpointId"]
    state.update(endpoint_gone=False, endpoint_id=endpoint_id)

    def _delete_endpoint(e=endpoint_id) -> None:
        if state["endpoint_gone"]:
            return
        _teardown(
            lambda: dl.delete_license_endpoint(licenseEndpointId=e), "ResourceNotFoundException"
        )()
        if not _gone(dl, e, 240.0):
            raise AssertionError(f"license endpoint {e!r} still readable 240 s after its delete")
        state["endpoint_gone"] = True

    ctx.on_cleanup(_delete_endpoint)
    assert _ID.match(endpoint_id), f"licenseEndpointId {endpoint_id!r} does not match le-<32 hex>"

    got = _settled(dl, endpoint_id, _wait_s(ctx))
    assert got["status"] == "READY", (
        f"license endpoint settled at {got['status']!r} ({got.get('statusMessage')!r}), not READY"
    )
    assert got["licenseEndpointId"] == endpoint_id, f"Get echoed {got['licenseEndpointId']!r}"
    assert got["vpcId"] == vpc_id, f"vpcId read back as {got.get('vpcId')!r}"
    assert got["subnetIds"] == [subnet_id], f"subnetIds read back as {got.get('subnetIds')!r}"
    assert got["securityGroupIds"] == [sg_id], (
        f"securityGroupIds read back as {got.get('securityGroupIds')!r}"
    )
    dns_shape = re.compile(
        r"^vpce-[0-9a-f]+-[a-z0-9]+\.vpce-svc-[0-9a-f]+\."
        + re.escape(ctx.region)
        + r"\.vpce\..+$"
    )
    assert isinstance(got.get("dnsName"), str) and dns_shape.match(got["dnsName"]), (
        "a READY license endpoint's dnsName is not a VPC endpoint DNS name in its Region: "
        f"{'present' if got.get('dnsName') else 'absent'}"
    )

    listed = _listed(dl).get(endpoint_id)
    assert listed is not None, "ListLicenseEndpoints does not list the READY license endpoint"
    assert (listed["status"], listed["vpcId"]) == ("READY", vpc_id), (
        f"listed as status {listed.get('status')!r} in VPC {listed.get('vpcId')!r}"
    )

    dl.delete_license_endpoint(licenseEndpointId=endpoint_id)
    assert _gone(dl, endpoint_id, _wait_s(ctx)), (
        f"license endpoint still readable after its delete: "
        f"{dl.get_license_endpoint(licenseEndpointId=endpoint_id)['status']!r}"
    )
    state["endpoint_gone"] = True
    assert endpoint_id not in _listed(dl), "ListLicenseEndpoints still lists the deleted endpoint"

    again = dl.delete_license_endpoint(licenseEndpointId=endpoint_id)
    status = again["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"deleting the deleted endpoint again answered HTTP {status!r}"
    assert not _listed(dl).get(endpoint_id), "a repeated delete brought the endpoint back"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
