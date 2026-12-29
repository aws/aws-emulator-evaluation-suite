"""fargate-service-spreads-its-tasks-one-per-availability-zone-of-its-subnets."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags


CHECK = "fargate-service-spreads-its-tasks-one-per-availability-zone-of-its-subnets"
GROUP = "placement"
SERVICES = ["ecs"]

def _poll_until(probe, predicate, *, timeout_s, interval_s, desc):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {desc}; last observed: {last!r}")


def _default_vpc_subnets(ctx):
    """The shared network's VPC and its public subnets in its first two zones, one per zone."""
    network = ctx.network()
    zones = sorted(network.subnets)
    if len(zones) < 2:
        raise AssertionError(f"the shared network has public subnets in {len(zones)} zone(s), need 2")
    return network.vpc_id, [network.subnets[zone] for zone in zones[:2]]


def _create_sg(ctx, vpc_id):
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ecs-elb-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real ecs/elbv2 behavioral check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_security_group_when_free(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id, IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": sg_id}]}]
    )
    return sg_id


def _create_execution_role(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-ecs-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn))
    # No fixed wait for IAM propagation: _wait_service_running below retries the
    # actual downstream effect (the task reaching RUNNING) for up to 420s, which
    # bounds the same propagation delay without a blind sleep.
    return role_arn


def _create_cluster(ctx):
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecs-cluster-")
    arn = ecs.create_cluster(clusterName=name)["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _drain_and_delete_ecs_cluster(ecs, arn))
    return arn


def _register_task_def(ctx, execution_role_arn, container_name="web", container_port=80):
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecs-taskdef-")
    resp = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=execution_role_arn,
        containerDefinitions=[
            {
                "name": container_name,
                "image": "public.ecr.aws/docker/library/httpd:2.4",
                "portMappings": [{"containerPort": container_port, "protocol": "tcp"}],
                "essential": True,
            }
        ],
    )
    arn = resp["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, arn))
    return arn






def _wait_service_running(ctx, cluster_arn, service_name, desired_count, timeout_s=420):
    ecs = ctx.client("ecs")

    def probe():
        d = ecs.describe_services(cluster=cluster_arn, services=[service_name])["services"][0]
        return d["runningCount"]

    return _poll_until(probe, lambda n: n >= desired_count, timeout_s=timeout_s, interval_s=15, desc="ECS service running count")




def _drain_and_delete_ecs_cluster(ecs, cluster, timeout_s=900.0, interval_s=10.0):
    """Stop a cluster's services and tasks, wait until the tasks have stopped, then delete it.

    DeleteCluster is refused while services, tasks or container instances remain, and a task's
    ENI stays in the shared network until the task has stopped, which keeps the network from
    being deleted.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s

    def arns(op, key, **kw):
        return [a for page in ecs.get_paginator(op).paginate(cluster=cluster, **kw) for a in page.get(key, [])]

    try:
        services = arns("list_services", "serviceArns")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ClusterNotFoundException":
            return
        raise
    for service in services:
        for call in (
            lambda s=service: ecs.update_service(cluster=cluster, service=s, desiredCount=0),
            lambda s=service: ecs.delete_service(cluster=cluster, service=s, force=True),
        ):
            try:
                call()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
                    raise
    while True:
        for task in arns("list_tasks", "taskArns", desiredStatus="RUNNING"):
            try:
                ecs.stop_task(cluster=cluster, task=task, reason="sim2real teardown")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                    raise
        stopping = arns("list_tasks", "taskArns", desiredStatus="STOPPED")
        live = []
        for i in range(0, len(stopping), 100):
            live += [t for t in ecs.describe_tasks(cluster=cluster, tasks=stopping[i:i + 100])["tasks"]
                     if t.get("lastStatus") != "STOPPED"]
        if not live and not arns("list_tasks", "taskArns", desiredStatus="RUNNING"):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"{len(live)} task(s) in {cluster} still not STOPPED after {timeout_s:.0f}s")
        time.sleep(interval_s)
    while True:
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code == "ClusterContainsContainerInstancesException":
                for instance in arns("list_container_instances", "containerInstanceArns"):
                    try:
                        ecs.deregister_container_instance(cluster=cluster, containerInstance=instance, force=True)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                            raise
            elif code not in (
                "ClusterContainsTasksException",
                "ClusterContainsServicesException",
                "UpdateInProgressException",
                "ResourceInUseException",
            ):
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _delete_security_group_when_free(ec2, sg_id, timeout_s=900.0, interval_s=15.0):
    """Delete a security group once the ENIs still holding it are released (DependencyViolation)."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)



def _retire_task_definition(ecs, task_definition: str) -> None:
    """Deregister a task definition revision, then delete it: a deregistered revision stays
    INACTIVE until DeleteTaskDefinitions removes it. An already-deleted revision is fine; any
    other failure raises."""
    from botocore.exceptions import ClientError

    try:
        described = ecs.describe_task_definition(taskDefinition=task_definition)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    arn = described["taskDefinitionArn"]
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {arn} teardown failed: {failures}")



@tags("axis:happy-path", "cap:c3", "plane:control", "depends:aws-managed-policy:AmazonECSTaskExecutionRolePolicy")
def run(ctx) -> None:
    """A Fargate service of two tasks in two subnets of different Availability Zones places one
    task in each zone; each task's availabilityZone is the zone of the subnet its ENI is in.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-placement.html
    """
    vpc_id, subnet_ids = _default_vpc_subnets(ctx)
    zones = {s["SubnetId"]: s["AvailabilityZone"] for s in
             ctx.client("ec2").describe_subnets(SubnetIds=subnet_ids)["Subnets"]}
    assert len(set(zones.values())) == 2, f"the two subnets must lie in two zones, got {zones!r}"
    sg_id = _create_sg(ctx, vpc_id)
    role = _create_execution_role(ctx)
    cluster = _create_cluster(ctx)
    task_def = _register_task_def(ctx, role)
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecs-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=task_def, desiredCount=2, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {"subnets": subnet_ids, "securityGroups": [sg_id],
                                                      "assignPublicIp": "ENABLED"}},
    )

    def _cleanup():
        from botocore.exceptions import ClientError

        try:
            ecs.update_service(cluster=cluster, service=name, desiredCount=0)
            ecs.delete_service(cluster=cluster, service=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException",
                                                     "ClusterNotFoundException"):
                raise

    ctx.on_cleanup(_cleanup)
    _wait_service_running(ctx, cluster, name, 2, timeout_s=600)
    arns = ecs.list_tasks(cluster=cluster, serviceName=name, desiredStatus="RUNNING")["taskArns"]
    tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
    assert len(tasks) == 2, f"the service runs {len(tasks)} tasks: {arns!r}"
    placed = []
    for t in tasks:
        eni = next(a for a in t["attachments"] if a["type"] == "ElasticNetworkInterface")
        subnet = next(d["value"] for d in eni["details"] if d["name"] == "subnetId")
        assert t["availabilityZone"] == zones[subnet], (
            f"task {t['taskArn']} reports zone {t['availabilityZone']!r}, its ENI is in {subnet} ({zones[subnet]})"
        )
        placed.append(t["availabilityZone"])
    assert sorted(placed) == sorted(set(zones.values())), (
        f"the two tasks must be spread one per zone {sorted(set(zones.values()))!r}, placed in {sorted(placed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
