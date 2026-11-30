"""asvpce-streaming-vpce-eni-delete-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-streaming-vpce-eni-delete-rejected"
GROUP = "negative-boundary"
SERVICES = ['ec2']

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The endpoint's requester-managed ENI cannot be deleted directly; only the endpoint releases it.

    A direct DeleteNetworkInterface on it fails InvalidParameterValue and the ENI survives;
    deleting the endpoint instead releases it.
    """
    ec2 = ctx.client("ec2")
    net = _run_network(ctx, ec2)
    ep = _streaming_vpce(ctx, ec2, net)
    vpce = ep["VpcEndpointId"]
    assert len(ep["NetworkInterfaceIds"]) == 1, f"one subnet, one ENI; got {ep['NetworkInterfaceIds']!r}"
    eni_id = ep["NetworkInterfaceIds"][0]
    # Only an AVAILABLE endpoint's ENI is attached; while the endpoint is still pending the ENI is not
    # yet in use, and a delete of it then is not the boundary under test.
    _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "available", timeout_s=300.0, interval_s=5.0,
          description=f"endpoint {vpce} available")
    eni = _poll(lambda: ec2.describe_network_interfaces(
                    Filters=[{"Name": "network-interface-id", "Values": [eni_id]}])["NetworkInterfaces"],
                lambda r: len(r) == 1 and r[0]["Status"] == "in-use", timeout_s=120.0,
                description=f"ENI {eni_id} in-use")[0]
    assert (eni["InterfaceType"], eni["RequesterManaged"], eni["VpcId"], eni["SubnetId"]) == (
        "vpc_endpoint", True, net["vpc"], net["subnets"][0]), (
        f"the endpoint ENI must be a requester-managed vpc_endpoint interface in the endpoint's subnet; "
        f"got {eni!r}")
    assert eni["Description"] == f"VPC Endpoint Interface {vpce}", f"ENI description is {eni['Description']!r}"

    refusal = _error_code(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id))
    assert refusal == ("InvalidParameterValue", f"Network interface '{eni_id}' is currently in use."), (
        f"deleting the endpoint's in-use ENI must be refused InvalidParameterValue naming {eni_id!r}; "
        f"got {refusal!r}")
    still = ec2.describe_network_interfaces(
        Filters=[{"Name": "network-interface-id", "Values": [eni_id]}])["NetworkInterfaces"]
    assert [e["NetworkInterfaceId"] for e in still] == [eni_id], f"the refused delete removed the ENI: {still!r}"

    state = _delete_vpce_and_wait(ec2, vpce)
    assert state == "deleted", f"endpoint {vpce} must reach 'deleted'; got {state!r}"
    absence = _absent_code(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id]))
    assert absence == ("InvalidNetworkInterfaceID.NotFound", f"The networkInterface ID '{eni_id}' does not exist"), (
        f"once the endpoint is deleted its ENI must be gone; describing it returned {absence!r}")


# ===== helpers =====
def _error_code(fn) -> tuple[str, str]:
    """The ClientError (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return str(err.get("Code")), str(err.get("Message"))
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> tuple[str, str]:
    """The ClientError (code, message) fn() raises, or ("<succeeded>", "") when it succeeds -- for
    asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return str(err.get("Code")), str(err.get("Message"))
    return "<succeeded>", ""


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource is findable by its tags only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, else raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "ResourceInUseException", "ConcurrentModificationException")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"could not delete {what}: {code}") from exc
        time.sleep(5.0)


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


def _service_name(ctx) -> str:
    return f"com.amazonaws.{ctx.region}.appstream.streaming"


def _service_azs(ec2, service: str) -> list[str]:
    """The AZs the streaming endpoint service is offered in, from the service catalogue itself."""
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    assert len(details) == 1, f"expected one catalogue entry for {service!r}; got {details!r}"
    return sorted(details[0]["AvailabilityZones"])


def _run_network(ctx, ec2) -> dict:
    """The run's shared VPC (ctx.network()), its subnets in AZs the streaming service serves, and
    that VPC's default security group."""
    shared = ctx.network()
    vpc = shared.vpc_id
    azs = _service_azs(ec2, _service_name(ctx))
    subnets = [(az, shared.subnets[az]) for az in shared.availability_zones if az in azs]
    assert subnets, f"the run's VPC {vpc} has no subnet in a streaming-service AZ {azs!r}"
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(sgs) == 1, f"VPC {vpc} must have one default security group; got {sgs!r}"
    return {"vpc": vpc, "subnets": [s for _, s in subnets],
            "azs": [az for az, _ in subnets], "sg": sgs[0]["GroupId"]}


def _vpce_state(ec2, vpce: str) -> str:
    """The endpoint's state. A deleted endpoint describes as `deleted` for a while and then drops out
    of DescribeVpcEndpoints altogether, so for an endpoint this check created, absent IS deleted."""
    found = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-endpoint-id", "Values": [vpce]}])["VpcEndpoints"]
    return found[0]["State"] if found else "deleted"


#: An Interface endpoint takes about two minutes from `deleting` to `deleted` (measured 121 s); its
#: ENI is released only then. Declared here so the suite budget follows the wait.
_VPCE_DELETE_DEADLINE_S = 420.0


def _delete_vpce_and_wait(ec2, vpce: str, *, timeout_s: float = _VPCE_DELETE_DEADLINE_S) -> str:
    """Delete one endpoint and poll until it is deleted (its ENI is only released then)."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce])
    return _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "deleted",
                 timeout_s=timeout_s, interval_s=10.0, description=f"endpoint {vpce} deleted")


def _streaming_vpce(ctx, ec2, net: dict, *, private_dns: bool | None = False, wait_on_delete: bool = False,
                    sg: str | None = None, **extra) -> dict:
    """An Interface endpoint for the AppStream STREAMING service, tagged at create.

    Private DNS is OFF unless asked for: the run's VPC is shared by concurrent checks, and only one
    endpoint per VPC may own the service's private DNS name. `wait_on_delete` makes the cleanup wait
    for `deleted`, which a VPC of our own needs before its subnet can go.
    """
    kwargs = {"VpcId": net["vpc"], "ServiceName": _service_name(ctx), "VpcEndpointType": "Interface",
              "SubnetIds": net["subnets"][:1],
              "TagSpecifications": _tagspec("vpc-endpoint", ctx.unique_name("sim2real-asvpce-vpce-"))}
    if private_dns is not None:  # None = omit the flag and take the service default
        kwargs["PrivateDnsEnabled"] = private_dns
    if sg is not None:
        kwargs["SecurityGroupIds"] = [sg]
    kwargs.update(extra)
    ep = ec2.create_vpc_endpoint(**kwargs)["VpcEndpoint"]
    vpce = ep["VpcEndpointId"]

    def _net() -> None:
        if wait_on_delete:
            _delete_vpce_and_wait(ec2, vpce)
        else:
            _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce]), f"endpoint {vpce}")

    ctx.on_cleanup(_net)
    return ep


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
