"""s3-gateway-endpoint-config-round-trips."""

from __future__ import annotations

import json
import time


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-gateway-endpoint-config-round-trips"
GROUP = "config-round-trip"
SERVICES = ['ec2', 'lambda', 's3']


# ===== helpers =====

_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, findable resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running `undo()` where a failed delete raises; only `not_found` codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_vpc(ec2, vpc_id: str, timeout_s: float = 300.0) -> None:
    """Teardown: DependencyViolation is retried every 2 s while the endpoint's route drains; gone
    is done, anything else raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


_READ_ONLY_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}
_DENY_ALL_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}]}
_INSTALLED_DEFAULT_POLICY = {"Version": "2008-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An explicit Gateway-endpoint PolicyDocument round-trips as supplied, a ModifyVpcEndpoint
    document replaces it, and ResetPolicy restores exactly the installed full-access default.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": _tags_kv() + [{"Key": "Name", "Value": _xname(ctx, "vpc")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))
    rtbs = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    assert len(rtbs) == 1, f"expected one main route table in {vpc_id}, got {rtbs!r}"
    service_name = f"com.amazonaws.{ctx.region}.s3"

    created = ec2.create_vpc_endpoint(
        VpcId=vpc_id, ServiceName=service_name, VpcEndpointType="Gateway",
        RouteTableIds=rtbs, PolicyDocument=json.dumps(_READ_ONLY_POLICY),
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _tags_kv()}],
    )["VpcEndpoint"]
    endpoint_id = created["VpcEndpointId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]),
        "InvalidVpcEndpointId.NotFound"))

    described = _poll_until(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda e: e["State"] == "available", timeout_s=120.0, interval_s=3.0,
        description=f"gateway endpoint {endpoint_id} available")

    # The SUPPLIED document survives; it is not discarded in favour of the service default.
    policy = json.loads(described["PolicyDocument"])
    assert policy == _READ_ONLY_POLICY, (
        f"the endpoint's policy is {policy!r}; expected the document supplied at create, "
        f"{_READ_ONLY_POLICY!r} — a service that discards it and installs its own default here "
        f"authorizes every caller through the endpoint, not just reads"
    )

    # ModifyVpcEndpoint's PolicyDocument replaces it, and the replacement converges async.
    modified = ec2.modify_vpc_endpoint(
        VpcEndpointId=endpoint_id, PolicyDocument=json.dumps(_DENY_ALL_POLICY))
    assert modified["Return"] is True, (
        f"ModifyVpcEndpoint reported Return={modified.get('Return')!r}, expected True"
    )
    after_modify = _poll_until(
        lambda: json.loads(ec2.describe_vpc_endpoints(
            VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]["PolicyDocument"]),
        lambda p: p == _DENY_ALL_POLICY, timeout_s=120.0, interval_s=3.0,
        description=f"policy on {endpoint_id} converged to the modified document")
    assert after_modify == _DENY_ALL_POLICY, (
        f"the endpoint's policy after modify is {after_modify!r}, expected {_DENY_ALL_POLICY!r}"
    )

    # ResetPolicy discards the caller's document and reinstalls the SAME default a no-policy
    # create gets — not an empty policy, not the document it is replacing.
    reset = ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, ResetPolicy=True)
    assert reset["Return"] is True, (
        f"ModifyVpcEndpoint(ResetPolicy=True) reported Return={reset.get('Return')!r}, expected True"
    )
    after_reset = _poll_until(
        lambda: json.loads(ec2.describe_vpc_endpoints(
            VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]["PolicyDocument"]),
        lambda p: p == _INSTALLED_DEFAULT_POLICY, timeout_s=120.0, interval_s=3.0,
        description=f"policy on {endpoint_id} reset to the installed default")
    assert after_reset == _INSTALLED_DEFAULT_POLICY, (
        f"the endpoint's policy after ResetPolicy is {after_reset!r}; expected the installed "
        f"full-access default {_INSTALLED_DEFAULT_POLICY!r}"
    )

    # Config facts of OUR endpoint, undisturbed by any of the policy changes above.
    final = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    assert final["RequesterManaged"] is False, (
        f"RequesterManaged is {final['RequesterManaged']!r}; this endpoint was created by the "
        f"caller, not on its behalf by another service"
    )
    assert final["IpAddressType"] == "ipv4", (
        f"IpAddressType is {final['IpAddressType']!r}, expected the 'ipv4' default"
    )
    assert final["OwnerId"] == ctx.account, (
        f"OwnerId is {final['OwnerId']!r}, expected the calling account {ctx.account!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
