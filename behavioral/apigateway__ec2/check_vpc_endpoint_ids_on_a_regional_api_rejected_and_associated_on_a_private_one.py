"""vpc-endpoint-ids-on-a-regional-api-rejected-and-associated-on-a-private-one."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-endpoint-ids-on-a-regional-api-rejected-and-associated-on-a-private-one"
GROUP = "private-endpoint"
SERVICES = ["apigateway", "ec2"]

_TAG_KEY = "sim2real"


def _ec2_tags(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paced(fn, **kwargs):
    """Call ``fn`` and wait out API Gateway's per-account create and delete pacing, eight tries."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _create_refusal(ctx, apigw, **request) -> tuple[str, str]:
    """The (code, message) a CreateRestApi is refused with; an API it creates is deleted, then raises."""
    try:
        made = _paced(apigw.create_rest_api, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(lambda: _paced(apigw.delete_rest_api, restApiId=made["id"]),
                             "NotFoundException"))
    raise AssertionError(f"expected CreateRestApi to be refused, but it created {made['endpointConfiguration']!r}")


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done`` holds; raise naming the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last={last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _api_names(apigw) -> set[str]:
    names: set[str] = set()
    for page in apigw.get_paginator("get_rest_apis").paginate():
        names.update(item["name"] for item in page["items"])
    return names


def _delete_endpoint(ec2, vpce_id: str, budget_s: float) -> None:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])

    def state():
        found = ec2.describe_vpc_endpoints(
            Filters=[{"Name": "vpc-endpoint-id", "Values": [vpce_id]}]
        )["VpcEndpoints"]
        return found[0]["State"].lower() if found else "gone"

    _wait_for(state, lambda s: s in ("gone", "deleted"), budget_s=budget_s,
              what="the interface endpoint to be deleted")


def _delete_after_enis(ec2, filter_name: str, value: str, delete, budget_s: float) -> None:
    """Delete once no network interface remains under ``value``, so the delete cannot conflict."""
    _wait_for(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": filter_name, "Values": [value]}])["NetworkInterfaces"],
        lambda enis: not enis, budget_s=budget_s, what=f"interfaces under {value} to drain",
    )
    delete()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """vpcEndpointIds are refused on a REGIONAL API, while a PRIVATE API takes the VPC's own
    execute-api endpoint, reads it back, and API Gateway refuses an endpoint id EC2 never issued.
    """
    try:
        _body(ctx)
    finally:
        # Interface endpoints and their network take minutes to delete; drain inside the budget.
        ctx.run_cleanups()


def _body(ctx) -> None:
    ec2 = ctx.client("ec2")
    apigw = ctx.client("apigateway")
    service_name = f"com.amazonaws.{ctx.region}.execute-api"

    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service_name])["ServiceDetails"]
    assert details, f"{service_name!r} is not offered in {ctx.region!r}"
    offered = set(details[0]["AvailabilityZones"])
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
        and z["ZoneName"] in offered
    )
    assert zones, f"no available zone hosts {service_name}; offered were {sorted(offered)!r}"

    octet = 16 + int(hashlib.sha256(ctx.unique_name("").encode()).hexdigest(), 16) % 200
    vpc_id = ec2.create_vpc(CidrBlock=f"10.{octet}.0.0/16",
                            TagSpecifications=_ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id],
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.{octet}.1.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=_ec2_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_after_enis(
        ec2, "subnet-id", subnet_id, lambda: ec2.delete_subnet(SubnetId=subnet_id),
        _budget_s(ctx, 300)), "InvalidSubnetID.NotFound"))

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-vpce-"), Description="sim2real endpoint group",
        VpcId=vpc_id, TagSpecifications=_ec2_tags("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_after_enis(
        ec2, "group-id", sg_id, lambda: ec2.delete_security_group(GroupId=sg_id),
        _budget_s(ctx, 300)), "InvalidGroup.NotFound"))

    vpce_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service_name,
        SubnetIds=[subnet_id], SecurityGroupIds=[sg_id], PrivateDnsEnabled=False,
        TagSpecifications=_ec2_tags("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _delete_endpoint(ec2, vpce_id, _budget_s(ctx, 300)),
                             "InvalidVpcEndpointId.NotFound"))
    endpoint = _wait_for(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0],
        lambda e: e["State"].lower() in ("available", "failed"),
        budget_s=_budget_s(ctx, 600), what="the execute-api endpoint to become available",
    )
    assert endpoint["State"].lower() == "available", (
        f"the execute-api endpoint ended {endpoint['State']!r}, expected available")

    # A REGIONAL API naming the endpoint is refused, and no API of that name is created.
    regional_name = ctx.unique_name("sim2real-xsvc-regional-")
    got = _create_refusal(
        ctx, apigw, name=regional_name, tags={_TAG_KEY: CHECK},
        endpointConfiguration={"types": ["REGIONAL"], "vpcEndpointIds": [vpce_id]})
    assert got == ("BadRequestException", "VPCEndpoints can only be specified with PRIVATE apis."), (
        f"a REGIONAL API naming a VPC endpoint was refused with {got!r}")
    assert regional_name not in _api_names(apigw), (
        "the refused REGIONAL create left an API of its name behind")

    # The legal neighbour: the same endpoint on a PRIVATE API is taken and read back.
    private_name = ctx.unique_name("sim2real-xsvc-private-")
    created = _paced(apigw.create_rest_api, name=private_name, tags={_TAG_KEY: CHECK},
                     endpointConfiguration={"types": ["PRIVATE"], "vpcEndpointIds": [vpce_id]})
    api_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: _paced(apigw.delete_rest_api, restApiId=api_id),
                             "NotFoundException"))
    read = apigw.get_rest_api(restApiId=api_id)
    conf = read["endpointConfiguration"]
    assert conf["types"] == ["PRIVATE"], f"the private API reads back types {conf['types']!r}"
    assert conf.get("vpcEndpointIds") == [vpce_id], (
        f"the private API reads back vpcEndpointIds {conf.get('vpcEndpointIds')!r}, "
        "expected exactly the VPC's own endpoint")
    assert read["disableExecuteApiEndpoint"] is False, (
        f"disableExecuteApiEndpoint defaulted to {read['disableExecuteApiEndpoint']!r}, not False")
    assert read["apiKeySource"] == "HEADER", (
        f"apiKeySource defaulted to {read['apiKeySource']!r}, not 'HEADER'")

    # An endpoint id of the right form that EC2 never issued is refused by API Gateway.
    unissued = "vpce-0" + hashlib.sha256(vpce_id.encode()).hexdigest()[:16]
    ghost_name = ctx.unique_name("sim2real-xsvc-ghost-")
    got = _create_refusal(
        ctx, apigw, name=ghost_name, tags={_TAG_KEY: CHECK},
        endpointConfiguration={"types": ["PRIVATE"], "vpcEndpointIds": [unissued]})
    code, message = got
    assert code == "BadRequestException", (
        f"a private API naming an endpoint EC2 never issued was refused with {got!r}")
    assert message.endswith("is not a valid VPC endpoint id") and unissued in message, (
        f"the refusal does not name the unissued endpoint as invalid: {message!r}")
    assert ghost_name not in _api_names(apigw), (
        "the refused create naming an unissued endpoint left an API of its name behind")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
