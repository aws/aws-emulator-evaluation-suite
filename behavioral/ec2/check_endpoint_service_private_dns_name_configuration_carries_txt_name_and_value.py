"""endpoint-service-private-dns-name-configuration-carries-txt-name-and-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-service-private-dns-name-configuration-carries-txt-name-and-value"
GROUP = "privatelink"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float = 420.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 120.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _delete_after_dependents(fn, label: str) -> None:
    """Retry a network delete while released interfaces still hold it, a bounded number of times."""
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 30))
    raise AssertionError(f"{label} never became deletable")


def _service_config(ec2, service_id: str) -> dict:
    found = ec2.describe_vpc_endpoint_service_configurations(ServiceIds=[service_id])
    configs = found["ServiceConfigurations"]
    assert len(configs) == 1, f"describing one service id returned {len(configs)} configurations"
    return configs[0]


def _service_state(ec2, service_id: str) -> str:
    try:
        return _service_config(ec2, service_id)["ServiceState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointServiceId.NotFound":
            return "gone"
        raise


def _nlb_state(elbv2, arn: str) -> str:
    try:
        return elbv2.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]["Code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return "gone"
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An endpoint service given a private DNS name describes a pending TXT verification record
    whose Name and Value the provider publishes; removing the name drops that configuration.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/manage-dns-names.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    label = ctx.unique_name("sim2real-pdns-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zone, "the Region described no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.177.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_after_dependents(lambda: ec2.delete_vpc(VpcId=vpc_id), "vpc"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.177.4.0/24", AvailabilityZone=zone[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_after_dependents(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "subnet"))

    nlb_arn = elbv2.create_load_balancer(
        Name=label[:32].rstrip("-"), Subnets=[subnet_id], Scheme="internal", Type="network",
        Tags=[{"Key": "sim2real", "Value": label}],
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def drop_nlb() -> None:
        _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=nlb_arn), "LoadBalancerNotFound")()
        _wait_for(ctx, lambda: _nlb_state(elbv2, nlb_arn), lambda s: s == "gone",
                  "load balancer delete", cap_s=300.0)

    ctx.on_cleanup(drop_nlb)
    _wait_for(ctx, lambda: _nlb_state(elbv2, nlb_arn), lambda s: s in ("active", "failed"),
              "load balancer provisioning")
    assert _nlb_state(elbv2, nlb_arn) == "active", "the network load balancer did not become active"

    dns_name = f"api.{label.lower()}.example.com"
    created = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[nlb_arn], AcceptanceRequired=True, PrivateDnsName=dns_name,
        TagSpecifications=spec("vpc-endpoint-service"),
    )["ServiceConfiguration"]
    service_id = created["ServiceId"]

    def drop_service() -> None:
        _teardown(lambda: ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id]),
                  "InvalidVpcEndpointServiceId.NotFound")()
        _wait_for(ctx, lambda: _service_state(ec2, service_id), lambda s: s in ("gone", "Deleted"),
                  "endpoint service delete", cap_s=300.0)

    ctx.on_cleanup(drop_service)

    config = _service_config(ec2, service_id)
    assert config["PrivateDnsName"] == dns_name, (
        f"PrivateDnsName described as {config.get('PrivateDnsName')!r}, expected {dns_name!r}"
    )
    record = config["PrivateDnsNameConfiguration"]
    assert record["State"] == "pendingVerification", f"verification state is {record['State']!r}"
    assert record["Type"] == "TXT", f"verification record type is {record['Type']!r}, expected 'TXT'"
    assert record.get("Name"), f"the verification record has no Name: {record!r}"
    assert record.get("Value"), f"the verification record has no Value: {record!r}"
    assert record["Name"] != record["Value"], f"Name and Value are the same string: {record!r}"
    assert created["PrivateDnsNameConfiguration"] == record, (
        f"CreateVpcEndpointServiceConfiguration returned {created['PrivateDnsNameConfiguration']!r}, "
        f"a later describe returned {record!r}"
    )

    again = _service_config(ec2, service_id)["PrivateDnsNameConfiguration"]
    assert again == record, f"a second describe changed the verification record: {again!r} vs {record!r}"

    ec2.modify_vpc_endpoint_service_configuration(ServiceId=service_id, RemovePrivateDnsName=True)
    removed = _wait_for(ctx, lambda: _service_config(ec2, service_id),
                        lambda c: "PrivateDnsName" not in c, "private DNS name removal", cap_s=120.0)
    assert not removed.get("PrivateDnsNameConfiguration"), (
        f"the verification record outlived its private DNS name: {removed['PrivateDnsNameConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
