"""asvpce-delete-vpc-endpoints-reports-unknown-id-per-item."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-delete-vpc-endpoints-reports-unknown-id-per-item"
GROUP = "vpc-endpoints"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVpcEndpoints is a bulk call: each unknown id in a batch gets its own Unsuccessful
    entry and exact message -- not one raise that abandons the batch, and not a single entry that
    hides the second bad id. The one real endpoint in the same batch still deletes.
    """
    ec2 = ctx.client("ec2")
    net = _run_network(ctx, ec2)
    vpce = _streaming_vpce(ctx, ec2, net)["VpcEndpointId"]
    bogus_a = "vpce-" + "0" * 17
    bogus_b = "vpce-" + "1" * 17

    resp = ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce, bogus_a, bogus_b])
    bad = {(u["ResourceId"], u["Error"]["Code"], u["Error"]["Message"]) for u in resp.get("Unsuccessful") or []}
    want = {
        (bogus_a, "InvalidVpcEndpoint.NotFound", f"user {ctx.account} does not own a resource {bogus_a}"),
        (bogus_b, "InvalidVpcEndpoint.NotFound", f"user {ctx.account} does not own a resource {bogus_b}"),
    }
    assert bad == want, (
        f"both unknown ids must be reported, each its own InvalidVpcEndpoint.NotFound entry with its "
        f"own message; got {resp.get('Unsuccessful')!r}")
    state = _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "deleted",
                  timeout_s=_VPCE_DELETE_DEADLINE_S, interval_s=10.0, description=f"endpoint {vpce} deleted")
    assert state == "deleted", f"the real endpoint in the batch must reach 'deleted'; got {state!r}"


# ===== helpers =====
def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource is findable by its tags only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise."""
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
                raise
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
