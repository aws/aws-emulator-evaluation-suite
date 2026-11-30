"""tgwc-awsvpc-service-with-six-security-groups-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "tgwc-awsvpc-service-with-six-security-groups-rejected"
GROUP = "ecs-network-derivation"
SERVICES = ["ec2", "ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An awsvpc service takes at most five security groups: six are refused and no service is left, while
    five in the same VPC create a service whose networkConfiguration lists exactly those five.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_AwsVpcConfiguration.html
    """
    ec2, ecs = ctx.client("ec2"), ctx.client("ecs")
    net = _network(ctx, "10.94.0.0/16")
    cluster = _cluster(ctx, "sim2real-tgwc-sg-", capacityProviders=["FARGATE"])
    td = _register(ctx, family=ctx.unique_name("sim2real-tgwc-td-"), networkMode="awsvpc",
                   requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
                   containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main"}])
    groups = [_security_group(ctx, ec2, net["vpc"], i) for i in range(6)]

    def create(name: str, sgs: list[str]) -> dict:
        svc = ecs.create_service(
            cluster=cluster, serviceName=name, taskDefinition=td["taskDefinitionArn"], desiredCount=0,
            launchType="FARGATE", tags=_ECS_TAGS,
            networkConfiguration={"awsvpcConfiguration": {"subnets": [net["subnet"]], "securityGroups": sgs,
                                                          "assignPublicIp": "DISABLED"}})["service"]
        ctx.on_cleanup(lambda: _drop_service(ctx, cluster, name))
        return svc

    bad = ctx.unique_name("sim2real-tgwc-six-")
    got = _error(lambda: create(bad, groups))
    assert got == ("InvalidParameterException", "security groups can have at most 5 items."), (
        f"an awsvpc service with six security groups should be refused, got {got!r}"
    )
    gone = ecs.describe_services(cluster=cluster, services=[bad])
    assert gone["services"] == [] and [f["reason"] for f in gone["failures"]] == ["MISSING"], (
        f"the refused service should not exist: {gone!r}"
    )

    good = create(ctx.unique_name("sim2real-tgwc-five-"), groups[:5])
    read = ecs.describe_services(cluster=cluster, services=[good["serviceName"]])["services"][0]
    listed = read["networkConfiguration"]["awsvpcConfiguration"]["securityGroups"]
    assert sorted(listed) == sorted(groups[:5]), f"the five-group service lists {sorted(listed)!r}"


def _security_group(ctx, ec2, vpc: str, index: int) -> str:
    """A tagged, rule-less security group in the check's VPC, deleted after the services."""
    name = ctx.unique_name(f"sim2real-tgwc-sg{index}-")
    sg = ec2.create_security_group(GroupName=name, Description="ECS service group", VpcId=vpc,
                                   TagSpecifications=_ec2_tags("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"security group {sg}"))
    return sg


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_GONE = ("NoSuchEntity", "ServiceNotFoundException", "ServiceNotActiveException",
         "ClusterNotFoundException", "RepositoryNotFoundException")
_DRAINING = ("DependencyViolation", "InvalidNetworkInterface.InUse", "ClusterContainsServicesException",
             "ClusterContainsTasksException", "UpdateInProgressException", "ResourceInUseException")


def _teardown(call, what: str, *, budget_s: float = 900.0) -> None:
    """One delete, retried while a dependency drains; a not-found is done, anything else raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound") or code.endswith(".NotFound") or code in _GONE:
                return
            if code not in _DRAINING or time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what}: {code}: {exc}") from exc
        time.sleep(10)


_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


def _ec2_tags(kind: str) -> list[dict]:
    """Tag at create: an id-only EC2 resource is reachable for cleanup by tag only."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx, cidr: str) -> dict:
    """A tagged VPC with one /24 subnet; the subnet delete waits out task ENIs ECS releases late."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    az = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])[0]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr.replace("0.0/16", "1.0/24"), AvailabilityZone=az,
                            TagSpecifications=_ec2_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sub), f"subnet {sub}"))
    return {"vpc": vpc, "subnet": sub}


def _cluster(ctx, prefix: str, **extra) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name, tags=_ECS_TAGS, **extra)
    ctx.on_cleanup(lambda: _teardown(lambda: ecs.delete_cluster(cluster=name), f"cluster {name}"))
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs, tags=_ECS_TAGS)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"deregister {arn}")
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"delete {arn}")

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Force-delete and wait until ECS reports the service INACTIVE, so the cluster delete can follow."""
    ecs = ctx.client("ecs")
    _teardown(lambda: ecs.delete_service(cluster=cluster, service=service, force=True), f"service {service}")
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=600.0, interval_s=10.0,
          description=f"service {service} INACTIVE")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
