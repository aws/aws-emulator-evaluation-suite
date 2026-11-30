"""asvpce-stack-without-access-endpoints-omits-the-key."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-stack-without-access-endpoints-omits-the-key"
GROUP = "access-endpoints"
SERVICES = ['appstream', 'ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:appstream-service-access")
def run(ctx) -> None:
    """A stack created WITHOUT access endpoints carries no AccessEndpoints key, beside one that does.

    An emulator filling in `AccessEndpoints: []` is not what AWS returns; the sibling stacks also
    share the same documented defaults, unchanged by attaching an endpoint.
    """
    ec2 = ctx.client("ec2")
    appstream = ctx.client("appstream")
    net = _own_network(ctx, ec2, "10.73.0.0/24")
    vpce = _streaming_vpce(ctx, ec2, net, wait_on_delete=True)["VpcEndpointId"]

    with_ep = ctx.unique_name("sim2real-asvpce-")
    bare = ctx.unique_name("sim2real-asvpce-")
    _create_stack(ctx, appstream, with_ep,
                  AccessEndpoints=[{"EndpointType": "STREAMING", "VpceId": vpce}])
    _create_stack(ctx, appstream, bare)

    a = _describe_stack(appstream, with_ep)
    b = _describe_stack(appstream, bare)
    assert a.get("AccessEndpoints") == [{"EndpointType": "STREAMING", "VpceId": vpce}], (
        f"control stack must list its endpoint; got {a.get('AccessEndpoints')!r}")
    assert "AccessEndpoints" not in b, (
        f"a stack created without access endpoints must carry no AccessEndpoints key; it reports "
        f"{b.get('AccessEndpoints')!r}")

    enabled = {"CLIPBOARD_COPY_FROM_LOCAL_DEVICE", "CLIPBOARD_COPY_TO_LOCAL_DEVICE", "FILE_UPLOAD",
               "FILE_DOWNLOAD", "PRINTING_TO_LOCAL_DEVICE"}
    for label, st in (("bare", b), ("with-endpoint", a)):
        perms = {u["Action"]: u["Permission"] for u in st.get("UserSettings") or []}
        assert {k: perms.get(k) for k in sorted(enabled)} == {k: "ENABLED" for k in sorted(enabled)}, (
            f"the {label} stack must default the clipboard/file/print actions to ENABLED; "
            f"UserSettings reports {perms!r}")
        assert perms.get("DOMAIN_SMART_CARD_SIGNIN") == "DISABLED", (
            f"the {label} stack must default DOMAIN_SMART_CARD_SIGNIN to DISABLED; got {perms!r}")
        assert st.get("ApplicationSettings") == {"Enabled": False}, (
            f"the {label} stack must default ApplicationSettings to disabled; got "
            f"{st.get('ApplicationSettings')!r}")
        assert st.get("StreamingExperienceSettings") == {"PreferredProtocol": "TCP"}, (
            f"the {label} stack must default the streaming protocol to TCP; got "
            f"{st.get('StreamingExperienceSettings')!r}")
        assert st.get("StackErrors") == [], f"the {label} stack reports errors {st.get('StackErrors')!r}"


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds -- for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at create, in the same call, so an id-only EC2 resource is always findable by tag."""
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
                raise AssertionError(f"teardown of {what} failed: {code}: {exc}") from exc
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
                 timeout_s=timeout_s, interval_s=2.0, description=f"endpoint {vpce} deleted")


def _streaming_vpce(ctx, ec2, net: dict, *, private_dns: bool | None = False, wait_on_delete: bool = False,
                    sg: str | None = None, **extra) -> dict:
    """An Interface endpoint for the AppStream STREAMING service, tagged at create.

    Private DNS is off unless asked for: only one endpoint per VPC may own the service's private
    DNS name. `wait_on_delete` makes the cleanup wait for `deleted`, which the VPC's subnet needs
    before it can go.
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
    return _absent_code(lambda: appstream.describe_stacks(Names=[name])) == "ResourceNotFoundException"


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
