"""asvpce-create-stack-five-access-endpoints-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-create-stack-five-access-endpoints-rejected"
GROUP = "negative-boundary"
SERVICES = ['appstream', 'ec2']

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:appstream-service-access")
def run(ctx) -> None:
    """AccessEndpoints is capped at four entries: a five-entry list fails ValidationException before
    the duplicate-type check runs, even though the five entries also repeat a type. An emulator
    that only implements the duplicate rule answers with the wrong code; the control is the one-entry list.
    """
    ec2 = ctx.client("ec2")
    appstream = ctx.client("appstream")
    net = _own_network(ctx, ec2, "10.73.0.0/24")
    vpce = _streaming_vpce(ctx, ec2, net)["VpcEndpointId"]

    one = {"EndpointType": "STREAMING", "VpceId": vpce}
    control = ctx.unique_name("sim2real-asvpce-")
    _create_stack(ctx, appstream, control, AccessEndpoints=[one])
    got = _describe_stack(appstream, control).get("AccessEndpoints")
    assert got == [one], f"control stack must list exactly {[one]!r}; it lists {got!r}"

    name = ctx.unique_name("sim2real-asvpce-")
    _register_stack_delete(ctx, appstream, name)
    five = [dict(one) for _ in range(5)]
    code, message = _error(lambda: appstream.create_stack(Name=name, AccessEndpoints=five))
    assert code == "ValidationException", (
        f"a five-entry AccessEndpoints list (max 4) must be refused ValidationException; got {code!r}")
    # Each entry's server-side repr embeds a content-derived object hash: mask it, the hash itself
    # carries no information the request didn't already assert via `code` and the entry count.
    normalized = re.sub(r"com\.amazonaws\.photon\.AccessEndpoint@[0-9a-f]+", "<entry>", message)
    expected_message = (
        "1 validation error detected: Value '[" + ", ".join(["<entry>"] * 5) + "]' at 'accessEndpoints' "
        "failed to satisfy constraint: Member must have length less than or equal to 4"
    )
    assert normalized == expected_message, (
        f"expected the length-violation message (entries masked) {expected_message!r}, got {normalized!r}")
    gone_code, gone_message = _absent(lambda: appstream.describe_stacks(Names=[name]))
    assert gone_code == "ResourceNotFoundException", (
        f"the refused CreateStack must not create {name!r}; describe_stacks returned {gone_code!r}")
    expected_gone_message = f"The stack {name} for account {ctx.account} does not exist."
    assert gone_message == expected_gone_message, (
        f"expected the not-found message {expected_gone_message!r}, got {gone_message!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _absent(fn) -> tuple[str, str | None]:
    """The (code, message) fn() raises, or ("<succeeded>", None) -- for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    return "<succeeded>", None


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining; a failed delete raises."""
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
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


def _own_network(ctx, ec2, cidr: str, *, dns_hostnames: bool = True) -> dict:
    """A tagged VPC of our own with one subnet in a streaming-service AZ (deleted last)."""
    vpc = ec2.create_vpc(CidrBlock=cidr,
                         TagSpecifications=_tagspec("vpc", ctx.unique_name("sim2real-asvpce-vpc-")))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    if dns_hostnames:
        ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    az = _service_azs(ec2, _service_name(ctx))[0]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", ctx.unique_name("sim2real-asvpce-sn-")))
    subnet = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(sgs) == 1, f"a new VPC gets exactly one default security group; {vpc} reports {sgs!r}"
    return {"vpc": vpc, "subnets": [subnet], "azs": [az], "sg": sgs[0]["GroupId"]}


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

    Private DNS is OFF unless asked for: the default VPC is shared by concurrent runs, and only one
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


def _stack_gone(appstream, name: str) -> bool:
    return _absent(lambda: appstream.describe_stacks(Names=[name]))[0] == "ResourceNotFoundException"


def _register_stack_delete(ctx, appstream, name: str) -> None:
    ctx.on_cleanup(lambda: _teardown(lambda: appstream.delete_stack(Name=name), f"appstream stack {name}"))


def _create_stack(ctx, appstream, name: str, **kwargs) -> dict:
    """CreateStack with the onboarding-role retry, cleanup registered before the create."""
    _register_stack_delete(ctx, appstream, name)
    return _retry_role(lambda: appstream.create_stack(Name=name, **kwargs))["Stack"]


def _describe_stack(appstream, name: str) -> dict:
    stacks = appstream.describe_stacks(Names=[name])["Stacks"]
    assert len(stacks) == 1, f"describe_stacks(Names=[{name!r}]) returned {stacks!r}"
    return stacks[0]


def _all_stack_names(appstream) -> list[str]:
    names, token = [], None
    while True:
        page = appstream.describe_stacks(**({"NextToken": token} if token else {}))
        names += [s["Name"] for s in page.get("Stacks") or []]
        token = page.get("NextToken")
        if not token:
            return names


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
