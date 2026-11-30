"""tgwc-service-subnets-spanning-ecs-and-cache-vpcs-rejected."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgwc-service-subnets-spanning-ecs-and-cache-vpcs-rejected"
GROUP = "validation"
SERVICES = ["ec2", "ecs", "elasticache"]

#: A desiredCount=0 service drains to INACTIVE and its cluster deletes within a minute (measured);
#: the bound covers the tail. A ceiling to fail at, never an asserted latency.
_SETTLE_DEADLINE_S = 180.0
_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService with subnets from two VPCs (the ECS subnet and the cache subnet group's subnet)
    is refused with InvalidParameterException and leaves the name MISSING; the same request with the
    ECS subnet alone is ACTIVE and reads back its subnet and security group.
    """
    ec2, ecs, ec = ctx.client("ec2"), ctx.client("ecs"), ctx.client("elasticache")
    net = _networks(ctx, ec2, ec)
    cluster, task_def = _ecs_estate(ctx, ecs)

    # The cache subnet, as the diagnosis reads it: the cache subnet group's own subnet list.
    grp = ec.describe_cache_subnet_groups(CacheSubnetGroupName=net["group"])["CacheSubnetGroups"][0]
    cache_subnets = [s["SubnetIdentifier"] for s in grp["Subnets"]]
    assert (grp["VpcId"], cache_subnets) == (net["cache_vpc"], [net["cache_subnet"]]), (
        f"the cache subnet group should sit in the cache VPC's one subnet, reads {grp!r}")
    vpc_of = {s["SubnetId"]: s["VpcId"] for s in ec2.describe_subnets(
        SubnetIds=[net["ecs_subnet"], cache_subnets[0]])["Subnets"]}
    assert vpc_of == {net["ecs_subnet"]: net["ecs_vpc"], cache_subnets[0]: net["cache_vpc"]}, (
        f"the two subnets should belong to the two different VPCs, read {vpc_of!r}")

    def create(name: str, subnets: list[str]) -> dict:
        return ecs.create_service(
            cluster=cluster, serviceName=name, taskDefinition=task_def, desiredCount=0,
            launchType="FARGATE", tags=[{"key": t["Key"], "value": t["Value"]} for t in _RES_TAGS],
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": subnets, "securityGroups": [net["ecs_sg"]], "assignPublicIp": "DISABLED"}})

    bad, good = ctx.unique_name("sim2real-tgwc-svc-"), ctx.unique_name("sim2real-tgwc-svc-")
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, bad))
    code, msg = _refusal(lambda: create(bad, [net["ecs_subnet"], cache_subnets[0]]))
    assert code == "InvalidParameterException", (
        f"subnets spanning two VPCs should be InvalidParameterException, got {code!r}: {msg[:200]!r}")
    want = "All input subnets must be from the same VPC."
    assert msg == want, f"the refusal should name the VPC mismatch: expected {want!r}, got {msg!r}"
    missing = ecs.describe_services(cluster=cluster, services=[bad])
    assert [f["reason"] for f in missing["failures"]] == ["MISSING"] and not missing["services"], (
        f"the refused service must not exist, DescribeServices reads {missing!r}")

    # Positive control: the identical request on the ECS subnet alone.
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, good))
    svc = create(good, [net["ecs_subnet"]])["service"]
    assert svc["status"] == "ACTIVE", f"the control service should be ACTIVE, CreateService returned {svc['status']!r}"
    got = ecs.describe_services(cluster=cluster, services=[good])["services"][0]
    cfg = got["networkConfiguration"]["awsvpcConfiguration"]
    assert (cfg["subnets"], cfg["securityGroups"]) == ([net["ecs_subnet"]], [net["ecs_sg"]]), (
        f"the control service should read back its one subnet and group, reads {cfg!r}")


def _networks(ctx, ec2, ec) -> dict:
    """The estate's two VPCs (one private subnet each, same AZ), the service security group in
    the ECS VPC and the cache subnet group in the cache VPC. Teardown registered before creates."""
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    out: dict = {}
    ctx.on_cleanup(lambda: _drop_networks(ec2, ec, out))
    for key, cidr, sub in (("ecs", "10.131.0.0/16", "10.131.1.0/24"), ("cache", "10.137.0.0/24", "10.137.0.0/26")):
        out[f"{key}_vpc"] = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
            {"ResourceType": "vpc", "Tags": _RES_TAGS}])["Vpc"]["VpcId"]
        out[f"{key}_subnet"] = ec2.create_subnet(
            VpcId=out[f"{key}_vpc"], CidrBlock=sub, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _RES_TAGS}])["Subnet"]["SubnetId"]
    out["ecs_sg"] = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-tgwc-svc-sg-"), Description="sim2real tgwc ECS service",
        VpcId=out["ecs_vpc"], TagSpecifications=[{"ResourceType": "security-group", "Tags": _RES_TAGS}])["GroupId"]
    name = ctx.unique_name("sim2real-tgwc-cache-")
    ec.create_cache_subnet_group(CacheSubnetGroupName=name, CacheSubnetGroupDescription="sim2real tgwc cache",
                                 SubnetIds=[out["cache_subnet"]], Tags=_RES_TAGS)
    out["group"] = name
    return out


def _ecs_estate(ctx, ecs):
    """The cluster and an awsvpc Fargate task definition (the image is never pulled)."""
    cluster = ctx.unique_name("sim2real-tgwc-")
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster))
    ecs.create_cluster(clusterName=cluster, tags=[{"key": t["Key"], "value": t["Value"]} for t in _RES_TAGS])
    td = ecs.register_task_definition(
        family=cluster, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        containerDefinitions=[{"name": "app", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                               "essential": True, "portMappings": [{"containerPort": 11211}]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_def(ecs, td))
    return cluster, td


def _drop_service(ecs, cluster, name):
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ClusterNotFoundException"):
            raise RuntimeError(f"service {name}: {exc}") from exc


def _drop_cluster(ecs, cluster):
    """DeleteCluster, retrying only while a just-deleted service is still draining (bounded)."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code not in ("ClusterContainsServicesException", "UpdateInProgressException") \
                    or time.monotonic() > deadline:
                raise RuntimeError(f"cluster {cluster}: {exc}") from exc
        time.sleep(5)


def _drop_task_def(ecs, td):
    try:
        ecs.deregister_task_definition(taskDefinition=td)
        ecs.delete_task_definitions(taskDefinitions=[td])
    except ClientError as exc:
        raise RuntimeError(f"task definition {td}: {exc}") from exc


def _drop_networks(ec2, ec, out):
    _leaks: list = []
    steps = []
    if "group" in out:
        steps.append(("cache subnet group", lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=out["group"]),
                      "CacheSubnetGroupNotFoundFault"))
    if "ecs_sg" in out:
        steps.append(("security group", lambda: ec2.delete_security_group(GroupId=out["ecs_sg"]),
                      "InvalidGroup.NotFound"))
    for key in ("ecs", "cache"):
        if f"{key}_subnet" in out:
            steps.append((f"{key} subnet", lambda k=key: ec2.delete_subnet(SubnetId=out[f"{k}_subnet"]),
                          "InvalidSubnetID.NotFound"))
        if f"{key}_vpc" in out:
            steps.append((f"{key} vpc", lambda k=key: ec2.delete_vpc(VpcId=out[f"{k}_vpc"]), "InvalidVpcID.NotFound"))
    for what, fn, gone in steps:
        deadline = time.monotonic() + _SETTLE_DEADLINE_S
        while True:
            try:
                fn()
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone:
                    break
                # A just-deleted service's ENI bookkeeping can hold the group or subnet briefly.
                if code == "DependencyViolation" and time.monotonic() < deadline:
                    time.sleep(5)
                    continue
                teardown_code = exc.response.get("Error", {}).get("Code", "")
                if (
                    not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
                ):
                    _leaks.append((f"{what}: {exc}", exc))
                break
    if _leaks:
        raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
            (e for _, e in _leaks if e is not None), None
        )


def _refusal(fn):
    """(code, message) of the error fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
