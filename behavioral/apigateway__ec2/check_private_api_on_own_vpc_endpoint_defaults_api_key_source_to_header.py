"""private-api-on-own-vpc-endpoint-defaults-api-key-source-to-header."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-api-on-own-vpc-endpoint-defaults-api-key-source-to-header"
GROUP = "private-endpoints"
SERVICES = ["apigateway", "ec2"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_REST_API_ID = r"[a-z0-9]{10}"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string matching ``pattern`` whole; reported by shape, never by value."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not an id of the form {pattern} "
        f"(type {type(value).__name__}, length {len(value) if isinstance(value, str) else 0})"
    )
    return value


def _network_teardown(undo, not_found: str):
    """Delete a network piece; an endpoint interface still releasing it is waited out, bounded."""

    def run_undo() -> None:
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
                time.sleep(min(20.0, 2.0 * 2**attempt))

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 300.0):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _execute_api_service(ec2) -> dict:
    """The Region's execute-api interface endpoint service, as EC2 lists it."""
    found = []
    token = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = ec2.describe_vpc_endpoint_services(**kwargs)
        found += [
            d
            for d in page["ServiceDetails"]
            if d["ServiceName"].endswith(".execute-api")
            and any(t["ServiceType"] == "Interface" for t in d["ServiceType"])
            and d.get("Owner") == "amazon"
        ]
        token = page.get("NextToken")
        if not token:
            break
    assert len(found) == 1, f"expected one execute-api interface service, found {len(found)}"
    return found[0]


def _endpoint_state(ec2, vpce_id: str) -> str:
    try:
        rows = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return "deleted"
        raise
    return rows[0]["State"].lower() if rows else "deleted"


def _delete_endpoint(ec2, vpce_id: str) -> None:
    """Delete the endpoint and wait until EC2 reports it gone, so its network can follow."""
    result = ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    failed = [u for u in result.get("Unsuccessful", []) if "NotFound" not in u["Error"]["Code"]]
    if failed:
        raise AssertionError(f"endpoint delete refused: {failed!r}")
    _wait_for(lambda: _endpoint_state(ec2, vpce_id), lambda s: s == "deleted", "endpoint deleted")


def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(20.0, 3.0 * 2**attempt))


def _own_network(ctx, ec2) -> tuple[str, str, str]:
    """A fresh VPC, one subnet in a zone the endpoint service offers, and a security group."""
    service = _execute_api_service(ec2)
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in service["AvailabilityZones"]
    )
    assert zones, f"no available zone offers the endpoint service: {service['AvailabilityZones']!r}"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "CreateVpc's VpcId")
    ctx.on_cleanup(_network_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.83.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "CreateSubnet's SubnetId")
    ctx.on_cleanup(
        _network_teardown(
            lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"
        )
    )
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-vpce-sg-"),
        Description="execute-api endpoint",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    _shaped(sg_id, r"sg-[0-9a-f]{8,17}", "CreateSecurityGroup's GroupId")
    ctx.on_cleanup(
        _network_teardown(
            lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"
        )
    )
    vpce_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service["ServiceName"],
        SubnetIds=[subnet_id],
        SecurityGroupIds=[sg_id],
        PrivateDnsEnabled=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _TAG}],
    )["VpcEndpoint"]["VpcEndpointId"]
    _shaped(vpce_id, r"vpce-[0-9a-f]{8,17}", "CreateVpcEndpoint's VpcEndpointId")
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, vpce_id), holds_earlier=True)
    state = _wait_for(
        lambda: _endpoint_state(ec2, vpce_id),
        lambda s: s in ("available", "failed"),
        "endpoint available",
    )
    assert state == "available", f"the execute-api endpoint ended {state!r}, expected 'available'"
    return vpc_id, vpce_id, service["ServiceName"]


def _private_apis(apigw) -> dict:
    """Every REST API by id, through the paginator."""
    pages = apigw.get_paginator("get_rest_apis").paginate()
    return {api["id"]: api for page in pages for api in page["items"]}


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A PRIVATE REST API created with the check's own execute-api VPC endpoint and no apiKeySource
    reads back apiKeySource HEADER and that endpoint id, and detaching it keeps the default.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-api-create.html
    """
    ec2 = ctx.client("ec2")
    apigw = ctx.client("apigateway")
    vpc_id, vpce_id, service_name = _own_network(ctx, ec2)

    described = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0]
    assert (described["VpcId"], described["ServiceName"]) == (vpc_id, service_name), (
        f"EC2 describes the endpoint in {described['VpcId'] == vpc_id and 'its VPC' or 'another VPC'}"
        f" for service {described['ServiceName']!r}, expected {service_name!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-privapi-")
    created = apigw.create_rest_api(
        name=name,
        endpointConfiguration={"types": ["PRIVATE"], "vpcEndpointIds": [vpce_id]},
        tags={"sim2real": CHECK},
    )
    api_id = _shaped(created["id"], _REST_API_ID, "CreateRestApi's id")
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    assert created.get("apiKeySource") == "HEADER", (
        f"CreateRestApi without apiKeySource answered {created.get('apiKeySource')!r}, expected 'HEADER'"
    )

    read = apigw.get_rest_api(restApiId=api_id)
    got = (
        read.get("apiKeySource"),
        read["endpointConfiguration"].get("types"),
        read["endpointConfiguration"].get("vpcEndpointIds"),
    )
    assert got == ("HEADER", ["PRIVATE"], [vpce_id]), (
        f"GetRestApi read (apiKeySource, types, endpoint ids match) = "
        f"{(got[0], got[1], got[2] == [vpce_id])!r}, expected ('HEADER', ['PRIVATE'], True)"
    )

    listed = _private_apis(apigw).get(api_id)
    assert listed is not None, "GetRestApis does not list the private API it just created"
    assert listed.get("apiKeySource") == "HEADER", (
        f"GetRestApis lists apiKeySource {listed.get('apiKeySource')!r}, expected 'HEADER'"
    )
    assert listed["endpointConfiguration"].get("vpcEndpointIds") == [vpce_id], (
        "GetRestApis does not list the API with exactly its own VPC endpoint id"
    )

    apigw.update_rest_api(
        restApiId=api_id,
        patchOperations=[
            {"op": "remove", "path": "/endpointConfiguration/vpcEndpointIds", "value": vpce_id}
        ],
    )
    after = apigw.get_rest_api(restApiId=api_id)
    left = after["endpointConfiguration"].get("vpcEndpointIds", [])
    assert left == [], f"after detaching its endpoint the API still lists {len(left)} endpoint id(s)"
    assert (after.get("apiKeySource"), after["endpointConfiguration"].get("types")) == (
        "HEADER",
        ["PRIVATE"],
    ), (
        f"detaching the endpoint changed the API to "
        f"{(after.get('apiKeySource'), after['endpointConfiguration'].get('types'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
