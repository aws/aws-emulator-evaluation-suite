"""ecsnrt-run-task-count-above-ten-rejected-before-the-empty-cluster-capacity-check."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-run-task-count-above-ten-rejected-before-the-empty-cluster-capacity-check"
GROUP = "placement"
SERVICES = ["ecs", "ec2"]

_NO_INSTANCES = ("InvalidParameterException", "No Container Instances were found in your cluster.")
_COUNT = ("InvalidParameterException", "Task count can not be greater than 10")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RunTask allows at most 10 tasks per call: count 11 is refused for the count, ahead of the empty-cluster
    capacity refusal and on Fargate alike, while count 2 on Fargate places two tasks.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html
    """
    ecs = ctx.client("ecs")
    net = _network(ctx, "10.93.0.0/16")
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")
    awsvpc = {"awsvpcConfiguration": {"subnets": [net["subnet"]]}}
    ec2_only = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-ec2-"), networkMode="awsvpc",
                         requiresCompatibilities=["EC2"],
                         containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_latest",
                                                "memoryReservation": 64}])["taskDefinitionArn"]
    fargate = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-fg-"), networkMode="awsvpc",
                        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
                        containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main"}])[
        "taskDefinitionArn"]

    got = _error(lambda: ecs.run_task(cluster=cluster, taskDefinition=ec2_only, launchType="EC2", count=1,
                                      networkConfiguration=awsvpc))
    assert got == _NO_INSTANCES, f"control: count 1 on the empty cluster should meet the capacity refusal, got {got!r}"
    got = _error(lambda: ecs.run_task(cluster=cluster, taskDefinition=ec2_only, launchType="EC2", count=11,
                                      networkConfiguration=awsvpc))
    assert got == _COUNT, f"count 11 should be refused for the count before capacity is considered, got {got!r}"
    got = _error(lambda: ecs.run_task(cluster=cluster, taskDefinition=fargate, launchType="FARGATE", count=11,
                                      networkConfiguration=awsvpc))
    assert got == _COUNT, f"count 11 on Fargate should be refused for the count, got {got!r}"
    left = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"] + \
        ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
    assert left == [], f"the refused RunTasks left tasks: {left!r}"

    placed = ecs.run_task(cluster=cluster, taskDefinition=fargate, launchType="FARGATE", count=2,
                          networkConfiguration=awsvpc, tags=_ECS_TAGS)
    for t in placed["tasks"]:
        ctx.on_cleanup(lambda a=t["taskArn"]: _stop_and_wait(ctx, cluster, a))
    assert placed["failures"] == [], f"count 2 on Fargate reported failures {placed['failures']!r}"
    assert len(placed["tasks"]) == 2, f"count 2 on Fargate should place 2 tasks, placed {len(placed['tasks'])}"
    listed = _poll(lambda: ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
                   + ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"],
                   lambda arns: len(arns) == 2, timeout_s=120.0, interval_s=5.0,
                   description="ListTasks shows the two placed tasks")
    assert sorted(listed) == sorted(t["taskArn"] for t in placed["tasks"]), (
        f"ListTasks shows {sorted(listed)!r}, RunTask placed {sorted(t['taskArn'] for t in placed['tasks'])!r}"
    )


def _stop_and_wait(ctx, cluster: str, task: str) -> None:
    """Stop the task and wait until it is STOPPED, so its ENI is released before the subnet delete."""
    ecs = ctx.client("ecs")
    _teardown(lambda: ecs.stop_task(cluster=cluster, task=task), f"task {task}")
    _poll(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"][0]["lastStatus"],
          lambda s: s == "STOPPED", timeout_s=600.0, interval_s=10.0, description=f"task {task} STOPPED")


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
