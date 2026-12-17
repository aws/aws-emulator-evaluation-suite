"""list-license-endpoints-item-agrees-with-get-license-endpoint-field-for-field."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-license-endpoints-item-agrees-with-get-license-endpoint-field-for-field"
GROUP = "license-endpoints"
SERVICES = ["deadline"]

_FIELDS = ("licenseEndpointId", "status", "statusMessage", "vpcId")
_ENDPOINT_ID = re.compile(r"^le-[0-9a-f]{32}$")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but a not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _window(ctx, want_s: float, reserve_s: float = 150.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - reserve_s))


def _list_item(dl, endpoint_id: str):
    """The ListLicenseEndpoints entry for ``endpoint_id`` across every page, or None."""
    for page in dl.get_paginator("list_license_endpoints").paginate():
        for item in page["licenseEndpoints"]:
            if item["licenseEndpointId"] == endpoint_id:
                return item
    return None


def _endpoint_gone(dl, endpoint_id: str, budget_s: float) -> None:
    """Poll GetLicenseEndpoint until it answers ResourceNotFoundException; raise otherwise."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = dl.get_license_endpoint(licenseEndpointId=endpoint_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"license endpoint still reads {status!r} {budget_s}s after delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _subnet_drained(ec2, subnet_id: str, budget_s: float) -> None:
    """Wait for the endpoint's network interfaces to leave the subnet; raise if any stays."""
    stop = time.monotonic() + budget_s
    while True:
        left = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"]
        if not left:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{len(left)} network interface(s) remain in the subnet")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one license endpoint, the ListLicenseEndpoints entry and GetLicenseEndpoint agree on
    licenseEndpointId, status, statusMessage and vpcId once it is READY, and both drop it after
    its delete.
    """
    dl = ctx.client("deadline")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-lerel-")
    net_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]
    held = {"endpoint": None}

    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.4.0/24", TagSpecifications=[{"ResourceType": "vpc", "Tags": net_tags}]
    )["Vpc"]["VpcId"]

    def _drop_network_after_endpoint(kind: str, undo, *not_found: str):
        def run_undo() -> None:
            if held["endpoint"] is not None:
                raise AssertionError(f"the license endpoint was not confirmed gone; {kind} kept")
            _teardown(undo, *not_found)()

        return run_undo

    ctx.on_cleanup(_drop_network_after_endpoint(
        "VPC", lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"
    ))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    zone = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zone, f"no available Availability Zone is offered in {ctx.region!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.77.4.0/27", AvailabilityZone=zone[-1],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": net_tags}],
    )["Subnet"]["SubnetId"]

    def _undo_subnet(s=subnet_id) -> None:
        _subnet_drained(ec2, s, 180.0)
        ec2.delete_subnet(SubnetId=s)

    ctx.on_cleanup(_drop_network_after_endpoint(
        "subnet", _undo_subnet, "InvalidSubnetID.NotFound"
    ))
    group_id = ec2.create_security_group(
        GroupName=label, Description="license endpoint group, no inbound rules", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": net_tags}],
    )["GroupId"]

    def _undo_group(g=group_id) -> None:
        _subnet_drained(ec2, subnet_id, 180.0)
        ec2.delete_security_group(GroupId=g)

    ctx.on_cleanup(_drop_network_after_endpoint(
        "security group", _undo_group, "InvalidGroup.NotFound"
    ))

    endpoint_id = dl.create_license_endpoint(
        clientToken=str(uuid.uuid4()), vpcId=vpc_id, subnetIds=[subnet_id],
        securityGroupIds=[group_id], tags={"sim2real": CHECK},
    )["licenseEndpointId"]
    held["endpoint"] = endpoint_id

    def _undo_endpoint(e=endpoint_id) -> None:
        if held["endpoint"] is None:
            return
        _teardown(lambda: dl.delete_license_endpoint(licenseEndpointId=e),
                  "ResourceNotFoundException")()
        _endpoint_gone(dl, e, 300.0)
        held["endpoint"] = None

    ctx.on_cleanup(_undo_endpoint)
    assert _ENDPOINT_ID.match(endpoint_id), f"CreateLicenseEndpoint returned {endpoint_id!r}"

    stop = time.monotonic() + _window(ctx, 900.0)
    pause = 2.0
    while True:
        got = dl.get_license_endpoint(licenseEndpointId=endpoint_id)
        item = _list_item(dl, endpoint_id)
        from_get = {k: got.get(k) for k in _FIELDS}
        from_list = None if item is None else {k: item.get(k) for k in _FIELDS}
        if got["status"] == "READY" and from_list == from_get:
            break
        if got["status"] not in ("CREATE_IN_PROGRESS", "READY") or time.monotonic() > stop:
            raise AssertionError(
                f"GetLicenseEndpoint read {got['status']!r}; the listed entry "
                f"{'is absent' if item is None else 'reads ' + repr(item.get('status'))}, "
                f"fields differing: "
                f"{[k for k in _FIELDS if from_list is None or from_list[k] != from_get[k]]!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    assert from_get["licenseEndpointId"] == endpoint_id, "Get answered for another endpoint"
    assert from_get["vpcId"] == vpc_id, "Get reports a VPC other than the one the endpoint was made in"
    assert from_get["statusMessage"] == "No status message provided.", (
        f"a READY endpoint's statusMessage reads {from_get['statusMessage']!r} on both reads, "
        "expected 'No status message provided.'"
    )

    dl.delete_license_endpoint(licenseEndpointId=endpoint_id)
    _endpoint_gone(dl, endpoint_id, _window(ctx, 300.0))
    held["endpoint"] = None
    stop = time.monotonic() + _window(ctx, 60.0, 60.0)
    while _list_item(dl, endpoint_id) is not None:
        if time.monotonic() > stop:
            raise AssertionError("ListLicenseEndpoints still lists the endpoint Get calls gone")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
