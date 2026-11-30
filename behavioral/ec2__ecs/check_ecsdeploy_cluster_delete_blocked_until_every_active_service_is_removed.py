"""ecsdeploy-cluster-delete-blocked-until-every-active-service-is-removed."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-cluster-delete-blocked-until-every-active-service-is-removed"
GROUP = "negative-boundary"
SERVICES = ["ec2", "ecs"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteCluster stays refused while ANY zero-task service is still ACTIVE: with two such
    services the count must drain 2 -> 1 -> 0, one DeleteService at a time, before the identical
    DeleteCluster call that was refused twice finally succeeds.
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    vpc = _vpc(ctx, ec2, "10.105.0.0/16")
    az_a, az_b = _azs(ec2, 2)
    sub_a, _ = _isolated_subnet(ctx, ec2, vpc, "10.105.0.0/19", az_a)
    sub_b, _ = _isolated_subnet(ctx, ec2, vpc, "10.105.32.0/19", az_b)
    sg = _sg(ctx, ec2, vpc)
    cluster = _cluster(ctx, ecs)
    td = _task_def(ctx, ecs, "registry.invalid/sim2real-ecsdeploy", _exec_role(ctx), _log_group(ctx))
    svc_a = _service(ctx, ecs, cluster, td["taskDefinitionArn"], [sub_a], sg)
    svc_b = _service(ctx, ecs, cluster, td["taskDefinitionArn"], [sub_b], sg)
    name_a, name_b = svc_a["serviceName"], svc_b["serviceName"]
    expected_message = "The Cluster cannot be deleted while Services are active."

    code, message = _error(lambda: ecs.delete_cluster(cluster=cluster))
    assert code == "ClusterContainsServicesException", (
        f"a cluster with 2 ACTIVE services must refuse deletion; got {code!r}")
    assert message == expected_message, f"expected the exact active-services message; got {message!r}"
    cl = ecs.describe_clusters(clusters=[cluster])["clusters"][0]
    assert (cl["status"], cl["activeServicesCount"]) == ("ACTIVE", 2), (
        f"the refused delete must leave the cluster ACTIVE with 2 services; got "
        f"{cl['status']!r}/{cl['activeServicesCount']!r}")

    _delete_service_and_wait(ecs, cluster, name_a)
    code, message = _error(lambda: ecs.delete_cluster(cluster=cluster))
    assert code == "ClusterContainsServicesException", (
        f"one service down, {name_b!r} still ACTIVE must still refuse deletion; got {code!r}")
    assert message == expected_message, f"expected the exact active-services message; got {message!r}"
    cl = ecs.describe_clusters(clusters=[cluster])["clusters"][0]
    assert (cl["status"], cl["activeServicesCount"]) == ("ACTIVE", 1), (
        f"the refused delete must now count down to the 1 remaining service; got "
        f"{cl['status']!r}/{cl['activeServicesCount']!r}")

    _delete_service_and_wait(ecs, cluster, name_b)
    deleted = ecs.delete_cluster(cluster=cluster)["cluster"]
    assert deleted["clusterName"] == cluster, f"DeleteCluster answered for {deleted['clusterName']!r}"
    final = _poll(lambda: ecs.describe_clusters(clusters=[cluster])["clusters"][0]["status"],
                  lambda s: s == "INACTIVE", timeout_s=120.0, interval_s=5.0,
                  description=f"cluster {cluster} INACTIVE")
    assert final == "INACTIVE", f"the cluster must end INACTIVE; got {final!r}"


def _delete_service_and_wait(ecs, cluster: str, name: str) -> None:
    ecs.delete_service(cluster=cluster, service=name)
    ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[name],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 300})


# ===== self-contained helpers =====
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _teardown(fn, what: str, *, timeout_s: float = 600.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises —
    on_cleanup already catches and aggregates each teardown's exception into one final
    RuntimeError, so raising here is how a leak becomes visible.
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
    """Tag at CREATE: an id-only EC2 resource is reachable by tag alone."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "Name", "Value": name}]}]


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-ecsdeploy-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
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
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tagspec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                                     f"route table {rt_id}"))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                                     f"association {assoc}"))
    return subnet, rt_id


def _sg(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-ecsdeploy-sg-")
    sg = ec2.create_security_group(GroupName=name, Description="Security group for ECS service tasks",
                                   VpcId=vpc, TagSpecifications=_tagspec("security-group", name))
    sg_id = sg["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg_id), f"sg {sg_id}"))
    return sg_id


def _cluster(ctx, ecs, *, insights: bool = True) -> str:
    name = ctx.unique_name("sim2real-ecsdeploy-cl-")
    kw = {"settings": [{"name": "containerInsights", "value": "enabled"}]} if insights else {}
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": "ecsdeploy"}], **kw)
    ctx.on_cleanup(lambda: _teardown(lambda: ecs.delete_cluster(cluster=name), f"cluster {name}"))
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
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    policy = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                                     f"detach {name}"))
    return arn


def _log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/ecsdeploy-")
    logs.create_log_group(logGroupName=name)
    ctx.on_cleanup(lambda: _teardown(lambda: logs.delete_log_group(logGroupName=name),
                                     f"log group {name}"))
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
        {"name": "service", "image": f"{uri}:v1", "cpu": 1792, "memory": 4096,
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
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"deregister {arn}")
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"delete {arn}")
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
