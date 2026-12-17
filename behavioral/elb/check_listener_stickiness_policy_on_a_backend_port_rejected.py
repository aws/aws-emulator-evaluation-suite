"""listener-stickiness-policy-on-a-backend-port-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listener-stickiness-policy-on-a-backend-port-rejected"
GROUP = "validation"
SERVICES = ["elb"]

_PORT = 8443
_INTERFACES_GONE_S = 300


class _Accepted(Exception):
    """A request real AWS refuses was accepted."""


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; raises if the call succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise _Accepted("the request was accepted")


def _drop(fn, *gone):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _drop_group(ec2, group):
    """Delete the group once the deleted load balancer has released its interfaces."""
    end = time.monotonic() + _INTERFACES_GONE_S
    pause = 2.0
    while ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group]}])["NetworkInterfaces"]:
        if time.monotonic() > end:
            raise AssertionError(f"interfaces still hold {group} after {_INTERFACES_GONE_S}s")
        time.sleep(pause)
        pause = min(10.0, pause * 1.5)
    _drop(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")


def _backend(elb, name):
    desc = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]
    return desc["BackendServerDescriptions"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A duration-based stickiness policy cannot be enabled on a backend instance port.

    The refusal leaves the port's ProxyProtocol policy in place, and that policy is re-accepted.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    net = ctx.network()
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-bsp-"),
        Description="sim2real classic load balancer, no inbound rule", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ec2, group))

    name = ctx.unique_name("sim2real-bsp-")
    elb.create_load_balancer(
        LoadBalancerName=name, Scheme="internal", Subnets=[net.subnet_ids[0]],
        SecurityGroups=[group],
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": _PORT,
                    "InstanceProtocol": "TCP", "InstancePort": _PORT}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(lambda: elb.delete_load_balancer(LoadBalancerName=name),
                                 "LoadBalancerNotFound"))

    proxy = ctx.unique_name("sim2real-pp-")
    elb.create_load_balancer_policy(
        LoadBalancerName=name, PolicyName=proxy, PolicyTypeName="ProxyProtocolPolicyType",
        PolicyAttributes=[{"AttributeName": "ProxyProtocol", "AttributeValue": "true"}])
    sticky = ctx.unique_name("sim2real-lbc-")
    elb.create_lb_cookie_stickiness_policy(
        LoadBalancerName=name, PolicyName=sticky, CookieExpirationPeriod=60)
    kinds = {p["PolicyName"]: p["PolicyTypeName"] for p in elb.describe_load_balancer_policies(
        LoadBalancerName=name, PolicyNames=[proxy, sticky])["PolicyDescriptions"]}
    want_kinds = {proxy: "ProxyProtocolPolicyType", sticky: "LBCookieStickinessPolicyType"}
    assert kinds == want_kinds, f"DescribeLoadBalancerPolicies typed them {kinds!r}"

    # Positive control: the backend-server policy type is accepted on the port.
    elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=name, InstancePort=_PORT, PolicyNames=[proxy])
    want = [{"InstancePort": _PORT, "PolicyNames": [proxy]}]
    assert _backend(elb, name) == want, f"after the control ELB lists {_backend(elb, name)!r}"

    got = _refusal(lambda: elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=name, InstancePort=_PORT, PolicyNames=[sticky]))
    expected = ("InvalidConfigurationRequest", f"{sticky} cannot be enabled")
    assert got == expected, f"refusal {got!r}, expected {expected!r}"

    # The refused call replaced nothing: the port still holds only the ProxyProtocol policy.
    kept = _backend(elb, name)
    assert kept == want, f"after the refusal ELB lists {kept!r}, expected {want!r}"
    elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=name, InstancePort=_PORT, PolicyNames=[proxy])
    again = _backend(elb, name)
    assert again == want, f"re-setting the control policy left {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
