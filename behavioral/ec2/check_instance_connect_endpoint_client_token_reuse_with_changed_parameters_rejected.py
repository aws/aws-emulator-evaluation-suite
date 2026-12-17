"""instance-connect-endpoint-client-token-reuse-with-changed-parameters-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-connect-endpoint-client-token-reuse-with-changed-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_GONE_EICE = ("InvalidInstanceConnectEndpointId.NotFound",)
_MISMATCH = "The specified client token is invalid. Generate a new token, and retry your request."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(fn, *, attempts: int = 8) -> None:
    """Retry a network delete while a released interface still holds it, backing off."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_spec(resource_type: str, name: str) -> list:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _endpoints_in_vpc(ec2, vpc_id: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"Filters": [{"Name": "vpc-id", "Values": [vpc_id]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_instance_connect_endpoints(**kwargs)
        found.extend(page["InstanceConnectEndpoints"])
        token = page.get("NextToken")
        if not token:
            return found


def _wait_state(ec2, endpoint_id: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        eps = ec2.describe_instance_connect_endpoints(InstanceConnectEndpointIds=[endpoint_id])[
            "InstanceConnectEndpoints"]
        state = eps[0]["State"] if eps else None
        if state == want:
            return eps[0]
        if state in ("create-failed", "delete-failed"):
            raise AssertionError(f"endpoint reached {state!r} while waiting for {want!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint state {state!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(2)


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    """Delete the endpoint once its create settles, then wait until it is gone from the subnet."""
    settle = time.monotonic() + 600
    while True:
        try:
            eps = ec2.describe_instance_connect_endpoints(
                InstanceConnectEndpointIds=[endpoint_id])["InstanceConnectEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE_EICE:
                return
            raise
        # A delete is refused with InvalidState while the endpoint is still being created.
        if not eps or eps[0]["State"] != "create-in-progress":
            break
        if time.monotonic() > settle:
            raise AssertionError(f"endpoint {endpoint_id} still create-in-progress after 600s")
        time.sleep(2)
    try:
        ec2.delete_instance_connect_endpoint(InstanceConnectEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _GONE_EICE:
            raise
        return
    deadline = time.monotonic() + 600
    while True:
        try:
            eps = ec2.describe_instance_connect_endpoints(
                InstanceConnectEndpointIds=[endpoint_id])["InstanceConnectEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE_EICE:
                return
            raise
        if not eps or eps[0]["State"] == "delete-complete":
            return
        if eps[0]["State"] == "delete-failed":
            raise AssertionError(f"endpoint {endpoint_id} reached delete-failed")
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {eps[0]['State']!r} after 600s of deletion")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reusing a CreateInstanceConnectEndpoint client token with PreserveClientIp changed fails with
    IdempotentParameterMismatch, makes no second endpoint, and the unchanged retry still succeeds.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-eice-")

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16",
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id)),
                             "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.8.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
                             "InvalidSubnetID.NotFound"))

    token = str(uuid.uuid4())
    original = {"SubnetId": subnet_id, "ClientToken": token, "PreserveClientIp": False,
                "TagSpecifications": _tag_spec("instance-connect-endpoint", name)}
    created = ec2.create_instance_connect_endpoint(**original)["InstanceConnectEndpoint"]
    endpoint_id = created["InstanceConnectEndpointId"]
    ctx.on_cleanup(lambda eid=endpoint_id: _delete_endpoint(ec2, eid), holds_earlier=True)
    assert created["PreserveClientIp"] is False, (
        f"created endpoint reports PreserveClientIp {created['PreserveClientIp']!r}, sent False")

    changed = dict(original, PreserveClientIp=True)
    refused = _error(lambda: ec2.create_instance_connect_endpoint(**changed))
    assert refused == ("IdempotentParameterMismatch", _MISMATCH), (
        f"reusing the token with PreserveClientIp changed answered {refused!r}")

    left = ctx.time_left()
    left = 900.0 if left is None else left
    ready = _wait_state(ec2, endpoint_id, "create-complete", max(30.0, min(600.0, left - 300)))
    assert ready["PreserveClientIp"] is False, (
        f"after the refused retry the endpoint reports PreserveClientIp {ready['PreserveClientIp']!r}")
    in_vpc = [e["InstanceConnectEndpointId"] for e in _endpoints_in_vpc(ec2, vpc_id)
              if e["State"] != "delete-complete"]
    assert in_vpc == [endpoint_id], (
        f"the VPC holds endpoints {in_vpc!r} after the refused retry; expected only {endpoint_id!r}")

    replay = ec2.create_instance_connect_endpoint(**original)["InstanceConnectEndpoint"]
    assert replay["InstanceConnectEndpointId"] == endpoint_id, (
        f"the unchanged retry returned {replay['InstanceConnectEndpointId']!r}, not {endpoint_id!r}")
    assert replay["PreserveClientIp"] is False, (
        f"the unchanged retry reports PreserveClientIp {replay['PreserveClientIp']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
