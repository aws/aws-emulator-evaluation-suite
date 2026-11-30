"""asvpce-update-stack-swaps-the-streaming-endpoint-and-releases-the-first."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-update-stack-swaps-the-streaming-endpoint-and-releases-the-first"
GROUP = "access-endpoints"
SERVICES = ["appstream", "ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:appstream-service-access")
def run(ctx) -> None:
    """UpdateStack with a STREAMING endpoint naming a second VPC endpoint replaces the first rather
    than adding to it, and deleting the first endpoint afterwards leaves the stack on the second:
    moving a stack to a new endpoint must not keep streaming bound to the old one.
    """
    ec2 = ctx.client("ec2")
    appstream = ctx.client("appstream")
    net = _own_network(ctx, ec2, "10.73.0.0/24")
    first = _streaming_vpce(ctx, ec2, net)
    second = _streaming_vpce(ctx, ec2, net)
    assert first != second, "the two endpoints share an id"

    name = ctx.unique_name("sim2real-asvpce-swap-")
    ctx.on_cleanup(_teardown(lambda: appstream.delete_stack(Name=name), "ResourceNotFoundException"))
    created = _retry_role(lambda: appstream.create_stack(
        Name=name, AccessEndpoints=[{"EndpointType": "STREAMING", "VpceId": first}]))["Stack"]
    assert created.get("AccessEndpoints") == [{"EndpointType": "STREAMING", "VpceId": first}], (
        f"CreateStack returned access endpoints {created.get('AccessEndpoints')!r}"
    )

    want = [{"EndpointType": "STREAMING", "VpceId": second}]
    updated = _retry_role(lambda: appstream.update_stack(Name=name, AccessEndpoints=want))["Stack"]
    assert updated.get("AccessEndpoints") == want, (
        f"UpdateStack returned {updated.get('AccessEndpoints')!r}, expected only the second endpoint"
    )
    assert _describe_stack(appstream, name).get("AccessEndpoints") == want, (
        f"after the swap DescribeStacks lists {_describe_stack(appstream, name).get('AccessEndpoints')!r}"
    )

    assert _delete_vpce_and_wait(ec2, first) == "deleted", "the first endpoint did not delete"
    after = _describe_stack(appstream, name).get("AccessEndpoints")
    assert after == want, f"after deleting the first endpoint the stack lists {after!r}"
    state = _vpce_state(ec2, second)
    assert state == "available", f"the second endpoint is {state!r}, expected 'available'"


#: An Interface endpoint takes about two minutes from `deleting` to `deleted`; its ENI is released
#: only then, so the subnet and VPC deletes wait behind it.
_VPCE_DELETE_DEADLINE_S = 420.0
_RETRYABLE = ("DependencyViolation", "InvalidNetworkInterface.InUse", "ResourceInUseException",
              "ConcurrentModificationException")


def _teardown(undo, *not_found: str, timeout_s: float = 300.0):
    """A cleanup running undo(): a draining dependency is retried within timeout_s, only
    not_found codes mean gone, and any other failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in _RETRYABLE or time.monotonic() > deadline:
                    raise
            time.sleep(5.0)

    return run_undo


def _poll(probe, predicate, *, timeout_s: float = 120.0, interval_s: float = 3.0,
          description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _service_name(ctx) -> str:
    return f"com.amazonaws.{ctx.region}.appstream.streaming"


def _own_network(ctx, ec2, cidr: str) -> dict:
    """A tagged VPC of the check's own with one subnet in an AZ the streaming service serves."""
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec(
        "vpc", ctx.unique_name("sim2real-asvpce-vpc-")))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[_service_name(ctx)])["ServiceDetails"]
    assert len(details) == 1, f"expected one catalogue entry for the streaming service, got {len(details)}"
    az = sorted(details[0]["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=_tagspec(
        "subnet", ctx.unique_name("sim2real-asvpce-sn-")))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return {"vpc": vpc, "subnet": subnet}


def _vpce_state(ec2, vpce: str) -> str:
    """The endpoint's state; an endpoint this check created that no longer describes is deleted."""
    found = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-endpoint-id", "Values": [vpce]}])["VpcEndpoints"]
    return found[0]["State"] if found else "deleted"


def _delete_vpce_and_wait(ec2, vpce: str) -> str:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce])
    return _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "deleted",
                 timeout_s=_VPCE_DELETE_DEADLINE_S, interval_s=10.0,
                 description=f"endpoint {vpce} deleted")


def _streaming_vpce(ctx, ec2, net: dict) -> str:
    """An available Interface endpoint for the streaming service, private DNS off, deleted (and
    waited for) on cleanup."""
    vpce = ec2.create_vpc_endpoint(
        VpcId=net["vpc"], ServiceName=_service_name(ctx), VpcEndpointType="Interface",
        SubnetIds=[net["subnet"]], PrivateDnsEnabled=False,
        TagSpecifications=_tagspec("vpc-endpoint", ctx.unique_name("sim2real-asvpce-vpce-")),
    )["VpcEndpoint"]["VpcEndpointId"]

    def _drop() -> None:
        if _vpce_state(ec2, vpce) != "deleted":
            assert _delete_vpce_and_wait(ec2, vpce) == "deleted", f"endpoint {vpce} did not delete"

    ctx.on_cleanup(_drop)
    _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "available", timeout_s=300.0,
          interval_s=5.0, description=f"endpoint {vpce} available")
    return vpce


def _retry_role(fn, timeout_s: float = 120.0):
    """Retry ONLY InvalidRoleException: AppStream refuses a service role it cannot use yet."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or time.monotonic() >= deadline:
                raise
            time.sleep(5.0)


def _describe_stack(appstream, name: str) -> dict:
    stacks = appstream.describe_stacks(Names=[name])["Stacks"]
    assert len(stacks) == 1, f"describe_stacks(Names=[{name!r}]) returned {len(stacks)} stacks"
    return stacks[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
