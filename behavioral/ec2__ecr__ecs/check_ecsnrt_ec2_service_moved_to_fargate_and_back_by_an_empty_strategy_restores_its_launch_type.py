"""ecsnrt-ec2-service-moved-to-fargate-and-back-by-an-empty-strategy-restores-its-launch-type."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ecsnrt-ec2-service-moved-to-fargate-and-back-by-an-empty-strategy-restores-its-launch-type"
GROUP = "diagnosis-walk"
SERVICES = ["ecs", "ecr", "ec2"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateService moves an EC2 launch-type service onto the FARGATE capacity provider, and an empty
    capacityProviderStrategy moves it back to the EC2 launch type, as DescribeServices and its primary deployment report.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
    """
    ecs = ctx.client("ecs")
    net = _network(ctx, "10.92.0.0/16")
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-", capacityProviders=["FARGATE"])
    repo = _repo(ctx)
    exec_role = _exec_role(ctx)
    td = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), networkMode="awsvpc",
                   requiresCompatibilities=["EC2", "FARGATE"], cpu="256", memory="512",
                   executionRoleArn=exec_role,
                   containerDefinitions=[{"name": "app", "image": f"{repo['repositoryUri']}:dev_build_service_main"}])
    svc = ctx.unique_name("sim2real-ecsnrt-svc-")
    ecs.create_service(cluster=cluster, serviceName=svc, taskDefinition=td["taskDefinitionArn"], desiredCount=0,
                       launchType="EC2", tags=_ECS_TAGS,
                       networkConfiguration={"awsvpcConfiguration": {"subnets": [net["subnet"]]}})
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, svc))

    def describe() -> dict:
        return ecs.describe_services(cluster=cluster, services=[svc])["services"][0]

    def strategy(s: dict) -> list:
        return [(p["capacityProvider"], p["weight"]) for p in s.get("capacityProviderStrategy") or []]

    before = describe()
    assert (before["launchType"], strategy(before)) == ("EC2", []), (
        f"control: the new service should be EC2 with no strategy, is {before.get('launchType')!r} {strategy(before)!r}"
    )

    ecs.update_service(cluster=cluster, service=svc, forceNewDeployment=True,
                       capacityProviderStrategy=[{"capacityProvider": "FARGATE", "weight": 1}])
    moved = _poll(describe, lambda s: strategy(s) == [("FARGATE", 1)], timeout_s=300.0, interval_s=5.0,
                  description="the service reports the FARGATE strategy")
    assert "launchType" not in moved, f"a capacity-provider service reports launchType {moved['launchType']!r}"
    assert strategy(moved["deployments"][0]) == [("FARGATE", 1)], (
        f"the primary deployment should carry the FARGATE strategy, carries {moved['deployments'][0]!r}"
    )

    ecs.update_service(cluster=cluster, service=svc, forceNewDeployment=True, capacityProviderStrategy=[])
    back = _poll(describe, lambda s: strategy(s) == [], timeout_s=300.0, interval_s=5.0,
                 description="the service drops its capacity provider strategy")
    assert back.get("launchType") == "EC2", (
        f"an empty strategy should restore the EC2 launch type, the service reports {back.get('launchType')!r}"
    )
    primary = back["deployments"][0]
    assert (primary.get("launchType"), strategy(primary)) == ("EC2", []), (
        f"the primary deployment should run on the EC2 launch type, is {primary!r}"
    )


def _repo(ctx) -> dict:
    """A tagged ECR repository whose URI the task definitions reference; force-deleted on cleanup."""
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecs-repo-")
    repo = ecr.create_repository(repositoryName=name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda: _teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                                     f"repository {name}"))
    return repo


def _exec_role(ctx) -> str:
    """The task execution role: trusted by ecs-tasks, with the managed execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecsnrt-exec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    policy = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                                     f"detach {name}"))
    return arn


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
