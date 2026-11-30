"""delete-vpc-rejected-while-vpc-endpoint-exists."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "delete-vpc-rejected-while-vpc-endpoint-exists"
GROUP = "error-propagation"
SERVICES = ['ec2', 'lambda', 's3']


# ===== helpers =====


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _err(fn):
    """The (code, message) a ClientError raises; raises AssertionError when fn() succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and printing [LEAK] for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _teardown(fn, what):
    """Run a teardown step. Returns cleanly on a not-found code; raises on anything else, so a
    failed delete is never silently swallowed."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise AssertionError(f"teardown failed to {what}: {exc}") from exc


def _main_route_table(ec2, vpc_id):
    rtbs = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    assert len(rtbs) == 1, f"expected one main route table in {vpc_id}, got {rtbs!r}"
    return rtbs[0]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVpc is refused while a gateway VPC endpoint still targets its route table — a
    dependency the VPC carries with no subnet at all — and the identical call then succeeds once
    the endpoint is gone.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/delete-vpc.html
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.87.0.0/16",
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_kv()}]
                            )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), f"delete vpc {vpc_id}"))
    main_rtb = _main_route_table(ec2, vpc_id)

    endpoint_id = ec2.create_vpc_endpoint(
        VpcId=vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway", RouteTableIds=[main_rtb],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _tags_kv()}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]),
        f"delete vpc endpoint {endpoint_id}"))

    described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    assert described["VpcId"] == vpc_id, (
        f"the endpoint reports VpcId {described['VpcId']!r}, expected {vpc_id!r}"
    )

    refused = _err(lambda: ec2.delete_vpc(VpcId=vpc_id))
    assert refused == (
        "DependencyViolation", f"The vpc '{vpc_id}' has dependencies and cannot be deleted."
    ), (
        f"deleting a VPC with no subnet but a live gateway endpoint must fail DependencyViolation "
        f"with the dependency message, got {refused!r} — an emulator that models the endpoint as "
        f"detached from the VPC's own deletability lets this delete through"
    )

    # The effect is absent: the refused delete did not partially remove the VPC or the endpoint.
    still = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert len(still) == 1 and still[0]["State"] == "available", (
        f"after the refused delete the VPC must be untouched; describe_vpcs returned {still!r}"
    )
    still_ep = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    assert [e["VpcEndpointId"] for e in still_ep] == [endpoint_id], (
        f"after the refused delete the endpoint must still describe; got {still_ep!r}"
    )

    # Positive control: remove the only dependency and the identical call succeeds.
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    ec2.delete_vpc(VpcId=vpc_id)
    gone = _err(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]))
    assert gone == ("InvalidVpcID.NotFound", f"The vpc ID '{vpc_id}' does not exist"), (
        f"after deleting the endpoint then the VPC, describe_vpcs must answer not-found with the "
        f"dead-id message, got {gone!r}"
    )

    # The dead id is unusable for a mutation too, not just unreadable.
    mutate = _err(lambda: ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.87.1.0/24"))
    assert mutate == ("InvalidVpcID.NotFound", f"The vpc ID '{vpc_id}' does not exist"), (
        f"creating a subnet on the deleted VPC must answer the same not-found, got {mutate!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
