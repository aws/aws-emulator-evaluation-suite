"""asvpce-streaming-vpce-custom-policy-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-streaming-vpce-custom-policy-rejected"
GROUP = "negative-boundary"
SERVICES = ['ec2']

@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The AppStream streaming service takes only the full-access endpoint policy.

    Any PolicyDocument on CreateVpcEndpoint -- even an allow-all one -- is refused InvalidParameter
    naming the service, and creates nothing; the same request without the policy is the control.
    """
    ec2 = ctx.client("ec2")
    net = _run_network(ctx, ec2)
    svc = ec2.describe_vpc_endpoint_services(ServiceNames=[_service_name(ctx)])["ServiceDetails"][0]
    assert svc["VpcEndpointPolicySupported"] is False, (
        f"the catalogue must mark the streaming service as not supporting endpoint policies; {svc!r}")

    name = ctx.unique_name("sim2real-asvpce-vpce-")
    policy = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]})
    refusal = _error_code(lambda: ec2.create_vpc_endpoint(
        VpcId=net["vpc"], ServiceName=_service_name(ctx), VpcEndpointType="Interface",
        SubnetIds=net["subnets"][:1], PrivateDnsEnabled=False, PolicyDocument=policy,
        TagSpecifications=_tagspec("vpc-endpoint", name)))
    assert refusal == ("InvalidParameter",
                        f"Service {_service_name(ctx)} only supports the full-access endpoint policy."), (
        f"a PolicyDocument on the streaming service must be refused InvalidParameter naming the "
        f"service; got {refusal!r}")
    leaked = ec2.describe_vpc_endpoints(Filters=[{"Name": "tag:Name", "Values": [name]}])["VpcEndpoints"]
    assert leaked == [], f"the refused create must create no endpoint; found {leaked!r}"

    ep = _streaming_vpce(ctx, ec2, net)
    found = ec2.describe_vpc_endpoints(VpcEndpointIds=[ep["VpcEndpointId"]])["VpcEndpoints"]
    assert [f["ServiceName"] for f in found] == [_service_name(ctx)], (
        f"the control create without a policy must be independently visible as {_service_name(ctx)!r}; "
        f"got {found!r}")


# ===== helpers =====
def _error_code(fn) -> tuple[str, str]:
    """The ClientError (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return str(err.get("Code")), str(err.get("Message"))
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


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


def _streaming_vpce(ctx, ec2, net: dict) -> dict:
    """An Interface endpoint for the AppStream STREAMING service, tagged at create, private DNS off:
    the run's VPC is shared by concurrent checks, and only one endpoint per VPC may own the
    service's private DNS name."""
    ep = ec2.create_vpc_endpoint(
        VpcId=net["vpc"], ServiceName=_service_name(ctx), VpcEndpointType="Interface",
        SubnetIds=net["subnets"][:1], PrivateDnsEnabled=False,
        TagSpecifications=_tagspec("vpc-endpoint", ctx.unique_name("sim2real-asvpce-vpce-")))["VpcEndpoint"]
    vpce = ep["VpcEndpointId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce]), f"endpoint {vpce}"))
    return ep


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
