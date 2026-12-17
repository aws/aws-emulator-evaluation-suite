"""vpc-build-reads-its-s3-source-and-writes-its-artifact-through-a-gateway-endpoint."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-build-reads-its-s3-source-and-writes-its-artifact-through-a-gateway-endpoint"
GROUP = "vpc-build"
SERVICES = ["codebuild", "ec2"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_TAG = "codebuild__ec2"
_CIDR = "10.63.0.0/24"
_SOURCE_KEY = "input/source.zip"
_ARTIFACT_PATH = "built"
_ARTIFACT_NAME = "bundle"
_BUILDSPEC = """version: 0.2
phases:
  build:
    commands:
      - mkdir -p out
      - printf 'vpc-build:' > out/result.txt
      - cat payload.txt >> out/result.txt
artifacts:
  files:
    - out/result.txt
  discard-paths: yes
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _zip(payload: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("buildspec.yml", _BUILDSPEC)
        zf.writestr("payload.txt", payload)
    return buf.getvalue()


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            eps = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not eps or eps[0]["State"].lower() == "deleted":
            return
        time.sleep(2.0)
    raise AssertionError(f"gateway endpoint still present 45s after its delete: {eps!r}")


def _role(ctx, iam, bucket: str, subnet_arn: str) -> str:
    """A service role for a VPC build reading one source object and writing one artifact prefix."""
    name = ctx.unique_name("sim2real-xsvc-cbvpcb-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeDhcpOptions",
                    "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface",
                    "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "ec2:CreateNetworkInterfacePermission",
         "Resource": f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:network-interface/*",
         "Condition": {"StringEquals": {"ec2:AuthorizedService": "codebuild.amazonaws.com"},
                       "ArnEquals": {"ec2:Subnet": [subnet_arn]}}},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
         "Resource": f"arn:{partition}:s3:::{bucket}/{_SOURCE_KEY}"},
        {"Effect": "Allow", "Action": ["s3:PutObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/{_ARTIFACT_PATH}/*"},
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetBucketAcl"],
         "Resource": f"arn:{partition}:s3:::{bucket}"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="vpc-build", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="vpc-build"),
                             "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A build attached to a VPC subnet with no internet route downloads its S3 source and
    uploads its artifact through the VPC's S3 gateway endpoint, running on an interface in that
    subnet; the artifact holds the bytes the source carried.
    """
    cb = ctx.client("codebuild")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-cbvpc-")[:63].lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    payload = ctx.unique_name("payload-")
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_zip(payload))

    def tagged(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _TAG}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_CIDR,
                               TagSpecifications=tagged("subnet"))["Subnet"]
    subnet_id = subnet["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-cbvpcb-sg-"), Description="sim2real vpc build",
        VpcId=vpc_id, TagSpecifications=tagged("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))
    rt_id = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=tagged("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                             "InvalidRouteTableID.NotFound"))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))

    services = ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-type", "Values": ["Gateway"]}])["ServiceDetails"]
    s3_services = [s["ServiceName"] for s in services if s["ServiceName"].endswith(".s3")]
    assert len(s3_services) == 1, f"gateway endpoint services ending in .s3: {s3_services!r}"
    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway", VpcId=vpc_id, ServiceName=s3_services[0],
        RouteTableIds=[rt_id], TagSpecifications=tagged("vpc-endpoint"))["VpcEndpoint"][
        "VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, endpoint_id))

    endpoint = _poll(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda ep: ep["State"].lower() == "available",
        budget_s=_budget(ctx, 120.0), what="the S3 gateway endpoint becoming available")
    assert endpoint["RouteTableIds"] == [rt_id], (
        f"the gateway endpoint is attached to {len(endpoint['RouteTableIds'])} route table(s), "
        f"not only the build subnet's"
    )
    prefix_lists = ec2.describe_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [s3_services[0]]}])["PrefixLists"]
    assert len(prefix_lists) == 1, f"prefix lists named for the S3 service: {prefix_lists!r}"
    s3_prefix_list = prefix_lists[0]["PrefixListId"]

    routes = ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]["Routes"]
    internet = [r for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert internet == [], f"the build subnet's route table has a default route: {internet!r}"
    via_endpoint = [r for r in routes if r.get("DestinationPrefixListId") == s3_prefix_list
                    and r.get("GatewayId") == endpoint_id]
    assert len(via_endpoint) == 1, (
        f"the build subnet's route table has {len(via_endpoint)} route(s) sending the S3 prefix "
        f"list to the gateway endpoint; routes {routes!r}"
    )

    role_arn = _role(ctx, iam, bucket, subnet["SubnetArn"])
    project = ctx.unique_name("sim2real-xsvc-cbvpcb-")[:150]
    vpc_config = {"vpcId": vpc_id, "subnets": [subnet_id], "securityGroupIds": [sg_id]}
    last = None
    for attempt in range(10):
        try:
            cb.create_project(
                name=project,
                source={"type": "S3", "location": f"{bucket}/{_SOURCE_KEY}"},
                artifacts={"type": "S3", "location": bucket, "path": _ARTIFACT_PATH,
                           "name": _ARTIFACT_NAME, "packaging": "NONE"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role_arn,
                vpcConfig=vpc_config,
                timeoutInMinutes=10,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": _TAG}],
            )
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
            last = exc
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    else:
        raise AssertionError(f"CreateProject with the new service role never succeeded: {last!r}")
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(cb, build_id), "ResourceNotFoundException"))
    build = _poll(lambda: cb.batch_get_builds(ids=[build_id])["builds"][0],
                  lambda b: b.get("buildComplete") is True,
                  budget_s=_budget(ctx, 900.0), what=f"build of {project} completing")
    phases = [(p["phaseType"], p.get("phaseStatus")) for p in build.get("phases", [])
              if p["phaseType"] != "COMPLETED"]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"VPC build ended {build['buildStatus']!r}; phases {phases!r}"
    )
    for phase in ("DOWNLOAD_SOURCE", "UPLOAD_ARTIFACTS"):
        assert (phase, "SUCCEEDED") in phases, f"phase {phase} not SUCCEEDED in {phases!r}"
    assert build["vpcConfig"]["subnets"] == [subnet_id], (
        f"the build ran with subnets {build['vpcConfig'].get('subnets')!r}, not the project's one"
    )
    eni = build.get("networkInterface", {})
    assert eni.get("subnetId") == subnet_id, (
        f"the build's network interface sits in subnet {eni.get('subnetId')!r}, not the "
        f"project's subnet"
    )

    key = f"{_ARTIFACT_PATH}/{_ARTIFACT_NAME}/result.txt"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body == f"vpc-build:{payload}", (
        f"artifact {key} holds {body!r}, expected the prefix plus the source payload {payload!r}"
    )

    # The subnet and security group can be deleted only once the build's interface is released.
    _poll(lambda: ec2.describe_network_interfaces(
              Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
          lambda found: found == [],
          budget_s=_budget(ctx, 600.0),
          what="every network interface in the build subnet being released")


def _stop_if_running(cb, build_id: str) -> None:
    build = cb.batch_get_builds(ids=[build_id])["builds"][0]
    if not build.get("buildComplete"):
        cb.stop_build(id=build_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
