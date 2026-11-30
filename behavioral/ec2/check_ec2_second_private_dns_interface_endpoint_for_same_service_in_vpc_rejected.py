"""ec2-second-private-dns-interface-endpoint-for-same-service-in-vpc-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-second-private-dns-interface-endpoint-for-same-service-in-vpc-rejected"
GROUP = "vpc-endpoint-dns"
SERVICES = ["ec2"]

_ENDPOINT_SERVICE = "states"


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, *, budget_s, what, interval_s=2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


def _error(fn):
    """The (code, message) ``fn`` is refused with. An unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC refuses a second interface endpoint with private DNS for a service that already has
    one, while the same request without private DNS is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/manage-dns-names.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    service = f"com.amazonaws.{ctx.region}.{_ENDPOINT_SERVICE}"
    offered = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"][0][
        "AvailabilityZones"
    ]
    subnet_ids = [net.subnets[az] for az in net.availability_zones if az in offered][:1]
    assert subnet_ids, f"no network subnet is in a zone {offered!r} that offers {service}"
    tag_spec = [
        {
            "ResourceType": "vpc-endpoint",
            "Tags": [{"Key": "sim2real", "Value": "second-private-dns-endpoint"}],
        }
    ]

    def create(private_dns):
        return ec2.create_vpc_endpoint(
            VpcEndpointType="Interface",
            VpcId=net.vpc_id,
            ServiceName=service,
            SubnetIds=subnet_ids,
            SecurityGroupIds=[net.security_group_id],
            PrivateDnsEnabled=private_dns,
            TagSpecifications=tag_spec,
        )["VpcEndpoint"]["VpcEndpointId"]

    def delete(endpoint_id):
        ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
        _poll(
            lambda: [
                e
                for e in ec2.describe_vpc_endpoints(
                    Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}]
                )["VpcEndpoints"]
                if e["State"].lower() != "deleted"
            ],
            lambda left: not left,
            budget_s=600,
            what="the endpoint to be deleted",
            interval_s=5,
        )

    first = create(True)
    ctx.on_cleanup(_teardown(lambda: delete(first), "InvalidVpcEndpointId.NotFound"))

    code, message = _error(lambda: create(True))
    assert code == "InvalidParameter", f"second private-DNS endpoint refused with {code!r}"
    expected = (
        f"private-dns-enabled cannot be set because there is already a conflicting DNS domain for "
        f"{_ENDPOINT_SERVICE}.{ctx.region}.amazonaws.com in the VPC {net.vpc_id}"
    )
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    # The legal neighbour: the same request without private DNS is accepted.
    second = create(False)
    ctx.on_cleanup(_teardown(lambda: delete(second), "InvalidVpcEndpointId.NotFound"))
    found = ec2.describe_vpc_endpoints(VpcEndpointIds=[second])["VpcEndpoints"]
    assert [e["PrivateDnsEnabled"] for e in found] == [False], f"second endpoint state {found!r}"
    still = ec2.describe_vpc_endpoints(VpcEndpointIds=[first])["VpcEndpoints"]
    assert [e["PrivateDnsEnabled"] for e in still] == [True], f"first endpoint state {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
