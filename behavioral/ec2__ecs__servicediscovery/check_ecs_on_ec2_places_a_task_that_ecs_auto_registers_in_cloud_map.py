"""ecs-on-ec2-places-a-task-that-ecs-auto-registers-in-cloud-map."""

from __future__ import annotations

import sys
import time
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-on-ec2-places-a-task-that-ecs-auto-registers-in-cloud-map"
GROUP = "ecs-on-ec2"
SERVICES = ['ec2', 'ecs', 'servicediscovery']


#: Poll deadline for the EC2 -> ECS-agent -> task-placement -> Cloud Map chain, in SECONDS.
#: It exceeds the 300 s per-check default, so it is declared here rather than taken from env.
#:
#: Measured end to end on real AWS twice: 63.7 s and 126.2 s from the first create to a RUNNING
#: task with the Cloud Map registration visible, plus ~30 s of teardown. 600 s is ~5x the slower
#: measurement, which covers a slow image pull from public.ecr.aws without hiding a real hang.
_ECS_PLACEMENT_DEADLINE_S = 600

#: The EC2-to-container-instance half of the same chain. Measured 25-50 s.
_ECS_CAPACITY_DEADLINE_S = 420


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition", ctx=None):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _cluster(ctx) -> str:
    """An empty ECS cluster, with its delete registered immediately.

    The delete retries: a cluster still holding an ACTIVE service raises
    ClusterContainsServicesException, and on_cleanup runs LIFO so the service delete has usually
    but not always drained by the time this runs.
    """
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-behav-ecs-cl-")
    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))
    return name


def _delete_cluster(ctx, name: str) -> None:
    ecs = ctx.client("ecs")
    for _ in range(60):
        try:
            for arn in ecs.list_container_instances(cluster=name)["containerInstanceArns"]:
                ecs.deregister_container_instance(cluster=name, containerInstance=arn, force=True)
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundException":
                return
            time.sleep(2)
    raise RuntimeError(f"could not delete ECS cluster {name}")


def _namespace(ctx, vpc: str) -> tuple[str, str]:
    """A private-DNS Cloud Map namespace, waited to SUCCESS. Returns (id, name).

    CreatePrivateDnsNamespace is ASYNCHRONOUS: it returns only an OperationId and the namespace
    does not exist until GetOperation reports SUCCESS. Measured 36-40 s on real AWS.
    """
    sd = ctx.client("servicediscovery")
    name = ctx.unique_name("sim2real-behav-ns-") + ".local"
    op = sd.create_private_dns_namespace(Name=name, Vpc=vpc)["OperationId"]
    operation = _poll(
        lambda: sd.get_operation(OperationId=op)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        timeout_s=_budget_s(ctx, 300.0), interval_s=2.0, ctx=ctx,
        description=f"CreatePrivateDnsNamespace operation {op} reached a terminal state",
    )
    assert operation["Status"] == "SUCCESS", (
        f"the namespace operation ended {operation['Status']!r}: "
        f"{operation.get('ErrorCode')!r} {operation.get('ErrorMessage')!r}"
    )
    ns_id = operation["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _delete_namespace(ctx, ns_id))
    return ns_id, name


def _delete_namespace(ctx, ns_id: str) -> None:
    """Retries: ResourceInUse until every Cloud Map service inside it is gone."""
    sd = ctx.client("servicediscovery")
    for _ in range(72):
        try:
            sd.delete_namespace(Id=ns_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            time.sleep(2)
    raise RuntimeError(f"could not delete Cloud Map namespace {ns_id}")


def _sd_service(ctx, ns_id: str, record_type: str = "SRV", custom_health: bool = True) -> dict:
    """A Cloud Map service in the namespace, with its delete registered immediately."""
    sd = ctx.client("servicediscovery")
    kwargs = {
        "Name": ctx.unique_name("sim2real-behav-sd-"),
        "NamespaceId": ns_id,
        "DnsConfig": {"DnsRecords": [{"Type": record_type, "TTL": 60}]},
    }
    if custom_health:
        kwargs["HealthCheckCustomConfig"] = {"FailureThreshold": 1}
    service = sd.create_service(**kwargs)["Service"]
    ctx.on_cleanup(lambda: _delete_sd_service(ctx, service["Id"]))
    return service


def _delete_sd_service(ctx, service_id: str) -> None:
    """Deregister every instance first: DeleteService raises ResourceInUse while any remain.

    Retries, because an ECS service that owned an auto-registered instance deregisters it
    ASYNCHRONOUSLY — measured ~45 s after desiredCount reached 0.
    """
    sd = ctx.client("servicediscovery")
    for _ in range(72):
        try:
            for inst in sd.list_instances(ServiceId=service_id).get("Instances") or []:
                try:
                    sd.deregister_instance(ServiceId=service_id, InstanceId=inst["Id"])
                except ClientError as err:
                    if err.response["Error"]["Code"] not in ("InstanceNotFound", "ServiceNotFound"):
                        raise
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServiceNotFound":
                return
            time.sleep(2)
    raise RuntimeError(f"could not delete Cloud Map service {service_id}")


def _task_definition(ctx, memory: int = 128) -> tuple[str, str]:
    """A bridge/EC2 task definition running nginx from the public ECR mirror.

    Returns (family, containerName). hostPort 0 asks ECS for an ephemeral host port, which is what
    makes the Cloud Map SRV registration carry a port the caller never chose.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-td-")
    container = "sim2real-app"
    ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": container,
            "image": "public.ecr.aws/docker/library/nginx:1.27",
            "essential": True, "cpu": 128, "memory": memory,
            "portMappings": [{"containerPort": 80, "hostPort": 0, "protocol": "tcp"}],
        }],
    )
    ctx.on_cleanup(lambda: _drop_task_definitions(ctx, family))
    return family, container


def _drop_task_definitions(ctx, family: str) -> None:
    ecs = ctx.client("ecs")
    try:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family):
            for arn in page["taskDefinitionArns"]:
                ecs.deregister_task_definition(taskDefinition=arn)
                ecs.delete_task_definitions(taskDefinitions=[arn])
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not drop task definitions for {family}: {exc}") from exc


def _service_names(ctx, cluster: str) -> list[str]:
    """Every service name on the cluster, PAGINATED."""
    ecs = ctx.client("ecs")
    assert ecs.can_paginate("list_services") is True, (
        "ecs.can_paginate('list_services') is False; real botocore declares a paginator "
        "for ECS ListServices, and an account may hold other services so page one is not the answer"
    )
    names = []
    for page in ecs.get_paginator("list_services").paginate(cluster=cluster):
        names.extend(arn.rsplit("/", 1)[-1] for arn in page["serviceArns"])
    return names


def _drop_service(ctx, cluster: str, service: str) -> None:
    ecs = ctx.client("ecs")
    try:
        ecs.update_service(cluster=cluster, service=service, desiredCount=0)
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException",
                                                 "ClusterNotFoundException"):
            raise RuntimeError(f"could not delete ECS service {service}: {exc}") from exc


def _own_network(ctx, cidr: str) -> dict:
    """A tagged VPC this check creates, with one public subnet behind an internet gateway in an AZ
    that offers t3.micro, so the container instance reaches ECS and public ECR with no NAT gateway.

    Called first in run(), so its teardown pops LAST in LIFO: after the instance is terminated and
    the namespace is gone. Every delete retries while the instance's ENI is still being released.
    """
    ec2 = ctx.client("ec2")
    want = "t3.micro"
    # [DEFAULT] Derive the AZ. An omitted AvailabilityZone lets AWS pick one that need not offer
    # the instance type, and a hardcoded name is the same gamble wearing a fixed string.
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"

    tags = [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-ecsec2-vpc-")}]
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    # A private DNS namespace needs both DNS attributes on the VPC it is bound to.
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=cidr.replace(".0.0/16", ".1.0/24"), AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": tags}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    ec2.create_route(RouteTableId=rt[0]["RouteTableId"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw)
    return {"vpc": vpc, "subnet": subnet}


def _delete_with_retry(fn, timeout_s: float = 600.0) -> None:
    """Retry a network delete while an ENI is released (DependencyViolation); raise otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _ec2_capacity(ctx, cluster: str, net: dict) -> dict:
    """One t3.micro registered into the cluster as an ECS container instance.

    RunInstances rather than an ASG plus capacity provider: launchType=EC2 only needs a registered
    container instance, and an ASG adds a much slower teardown.
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    want = "t3.micro"

    # The AMI is resolved at RUN time. CDK's EcsOptimizedImage.amazonLinux2023() is a synth-time
    # SSM public-parameter lookup, and a frozen AMI id rots.
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id",
    )["Parameter"]["Value"]

    profile = _instance_profile(ctx)
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"

    # A fresh instance profile is not immediately usable by RunInstances — measured 3 attempts,
    # ~10 s, failing InvalidParameterValue. IAM exposes no condition to poll, so a bounded retry at
    # first use is the correct shape.
    instance_id = None
    last = None
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        try:
            instance_id = ec2.run_instances(
                ImageId=image, InstanceType=want, MinCount=1, MaxCount=1,
                SubnetId=net["subnet"], IamInstanceProfile={"Name": profile},
                UserData=user_data,
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    {"Key": "Name", "Value": cluster},
                    {"Key": "sim2real", "Value": "behav-ecs-on-ec2"}]}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if time.monotonic() >= deadline:
                break
            time.sleep(2)
    if not instance_id and _budget_spent(ctx):
        raise TimeoutError(f"RunInstances succeeding (last error {last!r}): the run budget ended "
                           "first; not graded")
    assert instance_id, f"RunInstances never succeeded; last error was {last!r}"
    ctx.on_cleanup(lambda: _terminate(ctx, instance_id))

    arn = _poll(
        lambda: (ecs.list_container_instances(cluster=cluster)["containerInstanceArns"] or [None])[0],
        lambda a: a is not None,
        timeout_s=_budget_s(ctx, _ECS_CAPACITY_DEADLINE_S), interval_s=2.0, ctx=ctx,
        description=f"instance {instance_id} registered into cluster {cluster} as a container "
                    f"instance",
    )
    described = _poll(
        lambda: ecs.describe_container_instances(
            cluster=cluster, containerInstances=[arn])["containerInstances"][0],
        lambda d: d["status"] == "ACTIVE" and d["agentConnected"],
        timeout_s=_budget_s(ctx, _ECS_CAPACITY_DEADLINE_S), interval_s=2.0, ctx=ctx,
        description="the container instance is ACTIVE with its agent connected",
    )
    private_ip = ec2.describe_instances(InstanceIds=[instance_id])[
        "Reservations"][0]["Instances"][0]["PrivateIpAddress"]
    return {"instance_id": instance_id, "container_instance_arn": arn, "private_ip": private_ip,
            "registered": {r["name"]: r.get("integerValue") for r in
                           described["registeredResources"]}}


def _instance_profile(ctx) -> str:
    """An instance profile carrying AmazonEC2ContainerServiceforEC2Role.

    Teardown is registered in REVERSE DEPENDENCY order, not just LIFO: the role has to leave the
    profile before either can be deleted, and the managed policy has to be detached before the
    role.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-ecsec2-")
    policy = "arn:aws:iam::aws:policy/service-role/AmazonEC2ContainerServiceforEC2Role"
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(lambda: _drop_role(ctx, name, policy))
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _drop_instance_profile(ctx, name))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


def _drop_instance_profile(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_instance_profile(InstanceProfileName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"could not delete instance profile {name}: {exc}") from exc


def _drop_role(ctx, name: str, policy: str) -> None:
    iam = ctx.client("iam")
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=policy)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"could not delete role {name}: {exc}") from exc


def _terminate(ctx, instance_id: str) -> None:
    """Terminate and WAIT: delete_cluster cannot drop a container instance whose host is alive."""
    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _poll(
            lambda: ec2.describe_instances(InstanceIds=[instance_id])[
                "Reservations"][0]["Instances"][0]["State"]["Name"],
            lambda s: s == "terminated",
            timeout_s=300.0, interval_s=2.0, description=f"{instance_id} terminated",
        )
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidInstanceID.NotFound",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"could not terminate {instance_id}: {exc}") from exc


def _health(sd, service_id: str) -> dict:
    """GetInstancesHealthStatus, tolerating the lazy-creation window.

    Real AWS raises InstanceNotFound — and UpdateInstanceCustomHealthStatus raises ServiceNotFound —
    for ~18 s after a successful registration, before the health surface for the service exists at
    all. Returning an empty dict lets the caller poll for the real answer instead of erroring out
    with a code that names the wrong resource.
    """
    try:
        return sd.get_instances_health_status(ServiceId=service_id).get("Status") or {}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("InstanceNotFound", "ServiceNotFound"):
            return {}
        raise


@tags("axis:happy-path", "concern:e2e", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A task placed on a real EC2 container instance is auto-registered in Cloud Map under its task id,
    with AWS_INSTANCE_PORT the dynamic host port (not containerPort 80), the instance IP and the ECS
    attributes, and reports HEALTHY.
    """
    net = _own_network(ctx, "10.185.0.0/16")
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    cluster = _cluster(ctx)
    ns_id, ns_name = _namespace(ctx, net["vpc"])
    registry = _sd_service(ctx, ns_id)
    family, container = _task_definition(ctx)
    capacity = _ec2_capacity(ctx, cluster, net)
    assert capacity["registered"]["MEMORY"] > 128, (
        f"the container instance registered only {capacity['registered']['MEMORY']!r} MiB, which "
        f"cannot hold the 128 MiB task"
    )

    name = ctx.unique_name("sim2real-behav-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=family, desiredCount=1,
        launchType="EC2", schedulingStrategy="REPLICA",
        serviceRegistries=[{"registryArn": registry["Arn"], "containerName": container,
                            "containerPort": 80}],
    )
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, name))

    svc = _poll(
        lambda: ecs.describe_services(cluster=cluster, services=[name])["services"][0],
        lambda s: s["runningCount"] >= s["desiredCount"] >= 1,
        timeout_s=_budget_s(ctx, _ECS_PLACEMENT_DEADLINE_S), interval_s=2.0, ctx=ctx,
        description="the service reached runningCount >= desiredCount >= 1",
    )
    assert svc["runningCount"] == 1, (
        f"runningCount is {svc['runningCount']!r}, expected exactly 1 running task"
    )

    task_arns = ecs.list_tasks(cluster=cluster, serviceName=name)["taskArns"]
    assert len(task_arns) == 1, f"ListTasks reports {task_arns!r}, expected exactly one task"
    task = ecs.describe_tasks(cluster=cluster, tasks=task_arns)["tasks"][0]
    assert task["lastStatus"] == "RUNNING", (
        f"the task lastStatus is {task['lastStatus']!r}, expected RUNNING"
    )
    assert task["containerInstanceArn"] == capacity["container_instance_arn"], (
        f"the task placed on {task['containerInstanceArn']!r}, expected the instance this check "
        f"registered ({capacity['container_instance_arn']!r})"
    )
    task_id = task_arns[0].rsplit("/", 1)[-1]

    discovered = _poll(
        lambda: sd.discover_instances(
            NamespaceName=ns_name, ServiceName=registry["Name"],
            HealthStatus="ALL").get("Instances") or [],
        lambda got: len(got) == 1,
        timeout_s=_budget_s(ctx, _ECS_PLACEMENT_DEADLINE_S), interval_s=2.0, ctx=ctx,
        description="ECS auto-registered the running task in Cloud Map",
    )
    assert len(discovered) == 1, (
        f"Cloud Map discovers {len(discovered)} instances for one running task: {discovered!r}"
    )
    found = discovered[0]
    assert found["InstanceId"] == task_id, (
        f"the auto-registered Cloud Map InstanceId is {found['InstanceId']!r}, expected the ECS "
        f"task id {task_id!r} — the registration is keyed on the task, not the host"
    )

    attributes = found["Attributes"]
    assert attributes["AWS_INSTANCE_IPV4"] == capacity["private_ip"], (
        f"AWS_INSTANCE_IPV4 is {attributes.get('AWS_INSTANCE_IPV4')!r}, expected the container "
        f"instance's private address {capacity['private_ip']!r} — bridge networking publishes the "
        f"HOST's address, not a task ENI"
    )
    port = int(attributes["AWS_INSTANCE_PORT"])
    # hostPort 0 makes Docker pick an ephemeral host port; registering containerPort would publish
    # an SRV record pointing at a port nothing listens on.
    assert port != 80, (
        f"AWS_INSTANCE_PORT is {port!r}, the containerPort from the registry triplet. The task "
        f"definition asked for hostPort 0, so the registered port must be the EPHEMERAL HOST port "
        f"Docker chose"
    )
    binding = [b for b in task["containers"][0]["networkBindings"]
               if b.get("containerPort") == 80]
    assert len(binding) == 1, (
        f"the task reports networkBindings {task['containers'][0].get('networkBindings')!r}, "
        f"expected exactly one binding for containerPort 80"
    )
    assert binding[0]["hostPort"] == port, (
        f"Cloud Map registered port {port!r} but the task's own networkBindings report hostPort "
        f"{binding[0]['hostPort']!r}; the two must be the same number"
    )
    assert attributes["EC2_INSTANCE_ID"] == capacity["instance_id"], (
        f"EC2_INSTANCE_ID is {attributes.get('EC2_INSTANCE_ID')!r}, expected "
        f"{capacity['instance_id']!r}"
    )
    assert attributes["ECS_CLUSTER_NAME"] == cluster, (
        f"ECS_CLUSTER_NAME is {attributes.get('ECS_CLUSTER_NAME')!r}, expected {cluster!r}"
    )
    assert attributes["ECS_SERVICE_NAME"] == name, (
        f"ECS_SERVICE_NAME is {attributes.get('ECS_SERVICE_NAME')!r}, expected {name!r}"
    )
    assert attributes["ECS_TASK_DEFINITION_FAMILY"] == family, (
        f"ECS_TASK_DEFINITION_FAMILY is {attributes.get('ECS_TASK_DEFINITION_FAMILY')!r}, expected "
        f"{family!r}"
    )
    assert attributes["REGION"] == ctx.region, (
        f"REGION is {attributes.get('REGION')!r}, expected {ctx.region!r}"
    )
    assert attributes["AVAILABILITY_ZONE"] == task["availabilityZone"], (
        f"AVAILABILITY_ZONE is {attributes.get('AVAILABILITY_ZONE')!r}, the task reports "
        f"{task['availabilityZone']!r}"
    )
    assert attributes["AWS_INIT_HEALTH_STATUS"] == "HEALTHY", (
        f"AWS_INIT_HEALTH_STATUS is {attributes.get('AWS_INIT_HEALTH_STATUS')!r}; the custom "
        f"health config makes ECS seed the instance HEALTHY"
    )
    # Polled, not read once: the custom-health surface is created LAZILY. Measured on real AWS,
    # GetInstancesHealthStatus raises InstanceNotFound for ~18 s after a registration and can
    # report the instance before its status settles, so a single read races the service.
    health = _poll(
        lambda: _health(sd, registry["Id"]),
        lambda got: got.get(task_id) == "HEALTHY",
        timeout_s=_budget_s(ctx, _ECS_PLACEMENT_DEADLINE_S), interval_s=2.0, ctx=ctx,
        description=f"the custom health surface reports {task_id} HEALTHY",
    )
    assert health == {task_id: "HEALTHY"}, (
        f"the custom health surface reports {health!r}, expected {{{task_id!r}: 'HEALTHY'}} — one "
        f"entry, keyed on the ECS task id ECS registered"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
