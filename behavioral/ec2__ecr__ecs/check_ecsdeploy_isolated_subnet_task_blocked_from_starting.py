"""ecsdeploy-isolated-subnet-task-blocked-from-starting."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-isolated-subnet-task-blocked-from-starting"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ecr", "ecs"]

#: Measured on real AWS: a Fargate task in an isolated subnet gives up on the ECR auth call and
#: stops TaskFailedToStart about 300 s after the scale-up. A poll BUDGET, never an assertion.
_TASK_FAIL_DEADLINE_S = 720
_CONTROL_RUNNING_DEADLINE_S = 300

#: The control task pulls a PUBLIC image over the internet gateway, so it needs no ECR image.
_CONTROL_CONTAINERS = [{"name": "control", "essential": True,
                        "image": "public.ecr.aws/docker/library/busybox:1.36.1",
                        "command": ["sleep", "600"]}]


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:e2e", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Scaling the service up launches a task that never starts; a routed control task runs.

    Raising desiredCount on the isolated service stops its task with stopCode TaskFailedToStart at
    runningCount 0; a routed control task isolates the failure to the network.
    """
    ec2, ecr, ecs = ctx.client("ec2"), ctx.client("ecr"), ctx.client("ecs")
    vpc = _vpc(ctx, ec2, "10.96.0.0/16")
    az_a, az_b = _azs(ec2, 2)
    sub_a, _ = _isolated_subnet(ctx, ec2, vpc, "10.96.0.0/19", az_a)
    sub_b, _ = _isolated_subnet(ctx, ec2, vpc, "10.96.32.0/19", az_b)
    pub, _, _ = _public_subnet(ctx, ec2, vpc, "10.96.64.0/24", az_a)
    sg = _sg(ctx, ec2, vpc)
    repo = _repo(ctx, ecr)
    cluster = _cluster(ctx, ecs)
    exec_role = _exec_role(ctx)
    td = _task_def(ctx, ecs, repo["repositoryUri"], exec_role, _log_group(ctx))
    svc = _service(ctx, ecs, cluster, td["taskDefinitionArn"], [sub_a, sub_b], sg)
    name = svc["serviceName"]
    _rollout(ecs, cluster, name)

    # Positive control first: the same VPC, a routed subnet, a public image.
    family = ctx.unique_name("sim2real-ecsdeploy-ctl-")
    ctl_td = ecs.register_task_definition(
        family=family, cpu="256", memory="512", networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], containerDefinitions=_CONTROL_CONTAINERS,
    )["taskDefinition"]["taskDefinitionArn"]
    _register_td_cleanup(ctx, ecs, ctl_td)
    run_resp = ecs.run_task(cluster=cluster, taskDefinition=ctl_td, launchType="FARGATE",
                            networkConfiguration={"awsvpcConfiguration": {
                                "subnets": [pub], "securityGroups": [sg],
                                "assignPublicIp": "ENABLED"}})
    assert run_resp["failures"] == [], f"the control RunTask failed: {run_resp['failures']!r}"
    ctl = run_resp["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_and_drain(ecs, cluster, ctl))
    ctl_state = _poll(lambda: ecs.describe_tasks(cluster=cluster, tasks=[ctl])["tasks"][0],
                      lambda t: t["lastStatus"] in ("RUNNING", "STOPPED"),
                      timeout_s=_CONTROL_RUNNING_DEADLINE_S, interval_s=5.0,
                      description="control task reached RUNNING or STOPPED")
    assert ctl_state["lastStatus"] == "RUNNING", (
        f"the routed control task must run; it reached {ctl_state['lastStatus']!r} "
        f"stopCode={ctl_state.get('stopCode')!r}")

    # The act: scale the isolated service up, then wait for ANY stopped task of the service.
    ecs.update_service(cluster=cluster, service=name, desiredCount=1)
    ctx.on_cleanup(lambda: _scale_to_zero(ecs, cluster, name))
    stopped = _poll(
        lambda: ecs.list_tasks(cluster=cluster, serviceName=name, desiredStatus="STOPPED")["taskArns"],
        lambda arns: len(arns) >= 1, timeout_s=_TASK_FAIL_DEADLINE_S, interval_s=10.0,
        description=f"service {name} recorded a stopped task")
    task = _poll(lambda: ecs.describe_tasks(cluster=cluster, tasks=stopped[:1])["tasks"][0],
                 lambda t: t["lastStatus"] == "STOPPED", timeout_s=300.0, interval_s=10.0,
                 description="the failed task reached lastStatus STOPPED")
    assert task.get("stopCode") == "TaskFailedToStart", (
        f"a task with no route to its registry must fail to START; got stopCode "
        f"{task.get('stopCode')!r}")
    assert task["taskDefinitionArn"] == td["taskDefinitionArn"], (
        f"the stopped task ran {task['taskDefinitionArn']!r}, not the service's definition")
    assert "startedAt" not in task, (
        f"a task that failed to start must carry no startedAt; got {task.get('startedAt')!r}")
    enis = [a for a in task.get("attachments") or [] if a["type"] == "ElasticNetworkInterface"]
    assert len(enis) == 1, f"an awsvpc task holds exactly one ENI attachment; got {enis!r}"
    subnet = {d["name"]: d["value"] for d in enis[0]["details"]}.get("subnetId")
    assert subnet in (sub_a, sub_b), (
        f"the task's ENI must sit in a service subnet {[sub_a, sub_b]!r}; got {subnet!r}")
    names = sorted(c["name"] for c in task["containers"])
    assert names == ["log-router", "service"], f"both containers must be recorded; got {names!r}"
    assert all(c["lastStatus"] == "STOPPED" and "exitCode" not in c for c in task["containers"]), (
        f"no container may have run (no exitCode); got "
        f"{[(c['name'], c['lastStatus'], c.get('exitCode')) for c in task['containers']]!r}")
    desc = ecs.describe_services(cluster=cluster, services=[name])["services"][0]
    assert desc["runningCount"] == 0, (
        f"the service must still run 0 tasks after the failure; got {desc['runningCount']!r}")


def _scale_to_zero(ecs, cluster: str, name: str) -> None:
    try:
        ecs.update_service(cluster=cluster, service=name, desiredCount=0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFoundException":
            return
        raise


def _stop_and_drain(ecs, cluster: str, arn: str) -> None:
    """Stop the control task and wait for STOPPED, so its ENI is released before the subnet."""
    ecs.stop_task(cluster=cluster, task=arn, reason="sim2real control done")
    ecs.get_waiter("tasks_stopped").wait(cluster=cluster, tasks=[arn],
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 180})


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it (AssertionError on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, *, timeout_s: float = 600.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    Only a NotFound or NoSuchEntity code counts as already gone. Anything else, or a dependency
    that never drains within the budget, raises — the runner records it in cleanup_detail.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(10.0)


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE: an id-only EC2 resource can be found only by its tags."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "Name", "Value": name}]}]


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-ecsdeploy-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _azs(ec2, n: int) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region must offer {n} availability zones; got {zones!r}"
    return zones[:n]


def _isolated_subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> tuple[str, str]:
    """A PRIVATE_ISOLATED subnet as CDK builds one: its own route table, no default route."""
    name = ctx.unique_name("sim2real-ecsdeploy-sn-")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet)))
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tagspec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id)))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc)))
    return subnet, rt_id


def _public_subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> tuple[str, str, str]:
    """A subnet whose own route table sends 0.0.0.0/0 to an attached internet gateway."""
    subnet, rt_id = _isolated_subnet(ctx, ec2, vpc, cidr, az)
    name = ctx.unique_name("sim2real-ecsdeploy-igw-")
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tagspec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    return subnet, rt_id, igw


def _sg(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-ecsdeploy-sg-")
    sg = ec2.create_security_group(GroupName=name, Description="Security group for ECS service tasks",
                                   VpcId=vpc, TagSpecifications=_tagspec("security-group", name))
    sg_id = sg["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg_id)))
    return sg_id


def _repo(ctx, ecr) -> dict:
    """An ECR repository with no scan on push and AES256 encryption."""
    name = ctx.unique_name("sim2real-ecsdeploy-repo-")
    repo = ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": False},
        encryptionConfiguration={"encryptionType": "AES256"},
        tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["repository"]
    ctx.on_cleanup(lambda: _teardown(lambda: ecr.delete_repository(repositoryName=name, force=True)))
    return repo


def _cluster(ctx, ecs, *, insights: bool = True) -> str:
    name = ctx.unique_name("sim2real-ecsdeploy-cl-")
    kw = {"settings": [{"name": "containerInsights", "value": "enabled"}]} if insights else {}
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": "ecsdeploy"}], **kw)
    ctx.on_cleanup(lambda: _teardown(lambda: ecs.delete_cluster(cluster=name)))
    return name


def _exec_role(ctx) -> str:
    """The task execution role: trusted by ecs-tasks, with the managed execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecsdeploy-exec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name)))
    policy = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy)))
    return arn


def _log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/ecsdeploy-")
    logs.create_log_group(logGroupName=name)
    ctx.on_cleanup(lambda: _teardown(lambda: logs.delete_log_group(logGroupName=name)))
    return name


def _containers(ctx, uri: str, log_group: str) -> list[dict]:
    """The task's two containers: a non-essential Fluent Bit router, then the service."""
    return [
        {"name": "log-router", "image": f"{uri}:fluent-bit-latest", "cpu": 256,
         "memoryReservation": 512, "essential": False,
         "firelensConfiguration": {"type": "fluentbit"},
         "logConfiguration": {"logDriver": "awslogs", "options": {
             "awslogs-group": log_group, "awslogs-region": ctx.region,
             "awslogs-stream-prefix": "log-router"}}},
        {"name": "service", "image": f"{uri}:1.0", "cpu": 1792, "memory": 4096,
         "essential": True, "portMappings": [{"containerPort": 8443, "protocol": "tcp"}],
         "logConfiguration": {"logDriver": "awsfirelens"}},
    ]


def _task_def(ctx, ecs, uri: str, exec_role: str, log_group: str) -> dict:
    """Register the Fargate task definition; deregister + delete on cleanup."""
    family = ctx.unique_name("sim2real-ecsdeploy-td-")
    td = ecs.register_task_definition(
        family=family, cpu="2048", memory="4096", networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], executionRoleArn=exec_role,
        ephemeralStorage={"sizeInGiB": 40}, containerDefinitions=_containers(ctx, uri, log_group),
    )["taskDefinition"]
    _register_td_cleanup(ctx, ecs, td["taskDefinitionArn"])
    return td


def _register_td_cleanup(ctx, ecs, arn: str) -> None:
    def _drop() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn))
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]))
    ctx.on_cleanup(_drop)


def _service(ctx, ecs, cluster: str, td_arn: str, subnets: list[str], sg: str, **extra) -> dict:
    """A zero-desired Fargate service in the given subnets, circuit breaker on, no public IP."""
    name = ctx.unique_name("sim2real-ecsdeploy-svc-")
    kw = {"deploymentConfiguration": {"deploymentCircuitBreaker": {"enable": True,
                                                                   "rollback": True}}}
    kw.update(extra)
    svc = ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=td_arn, desiredCount=0,
        launchType="FARGATE", platformVersion="1.4.0", enableExecuteCommand=False,
        networkConfiguration={"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [sg],
                                                      "assignPublicIp": "DISABLED"}},
        **kw)["service"]
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, name))
    return svc


def _delete_service(ecs, cluster: str, name: str) -> None:
    """Force-delete and wait for INACTIVE, so the cluster delete that follows is not refused."""
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ServiceNotActiveException"):
            return
        raise
    ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[name],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 300})


def _rollout(ecs, cluster: str, name: str, timeout_s: float = 300.0) -> dict:
    """Poll the service until its PRIMARY deployment reaches ANY terminal rollout state."""
    return _poll(lambda: ecs.describe_services(cluster=cluster, services=[name])["services"][0],
                 lambda s: s["deployments"][0].get("rolloutState") in ("COMPLETED", "FAILED"),
                 timeout_s=timeout_s, interval_s=5.0,
                 description=f"service {name} rollout reached a terminal state")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
