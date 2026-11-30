"""ecs-all-at-once-blue-green-pins-primary-task-set-to-new-revision."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-all-at-once-blue-green-pins-primary-task-set-to-new-revision"
GROUP = "ecs-blue-green-cutover"
SERVICES = ["codedeploy", "ec2", "ecs", "elbv2", "iam"]

_TERMINAL = frozenset({"Succeeded", "Failed", "Stopped"})
_ORIGIN_BODY = "origin-revision"
_REPLACEMENT_BODY = "replacement-revision"
_CONTAINER_NAME = "web"
_CONTAINER_PORT = 8080


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A succeeded CodeDeployDefault.ECSAllAtOnce blue/green deployment leaves the ECS
    service's PRIMARY task set pinned to the new task definition revision, and the ALB
    serves that revision's response body rather than the one it replaced.
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    iam = ctx.client("iam")
    codedeploy = ctx.client("codedeploy")

    vpc_id, subnet_ids, alb_sg_id, task_sg_id = _provision_network(ctx, ec2)
    cluster_name = _provision_cluster(ctx, ecs)
    family = ctx.unique_name("sim2real-xsvc-td-")
    origin_td_arn = _register_task_definition(ctx, ecs, family, _ORIGIN_BODY)

    origin_tg_name, origin_tg_arn, standby_tg_name, standby_tg_arn = _provision_target_groups(
        ctx, elbv2, vpc_id
    )
    lb_dns_name, listener_arn = _provision_load_balancer(
        ctx, elbv2, subnet_ids, alb_sg_id, origin_tg_arn
    )
    service_name = _provision_service(
        ctx, ecs, cluster_name, origin_td_arn, subnet_ids, task_sg_id, origin_tg_arn
    )

    _await_running_count(ctx, ecs, cluster_name, service_name, 1)
    _await_targets_healthy(ctx, elbv2, origin_tg_arn, 1)

    origin_set = _await_primary_task_set(ctx, ecs, cluster_name, service_name, origin_td_arn, 1)
    assert origin_set["taskDefinition"] == origin_td_arn, (
        f"before any CodeDeploy deployment, the PRIMARY task set points at "
        f"{origin_set['taskDefinition']!r}, expected the originally-deployed revision "
        f"{origin_td_arn!r}"
    )
    _await_alb_body(ctx, lb_dns_name, _ORIGIN_BODY)

    service_role_arn = _provision_codedeploy_role(ctx, iam)
    application_name = _provision_application(ctx, codedeploy)
    deployment_group_name = _provision_deployment_group(
        ctx, codedeploy, application_name, service_role_arn,
        cluster=cluster_name, service_name=service_name,
        origin_tg_name=origin_tg_name, standby_tg_name=standby_tg_name,
        listener_arn=listener_arn,
    )

    replacement_td_arn = _register_task_definition(ctx, ecs, family, _REPLACEMENT_BODY)
    deployment_id = codedeploy.create_deployment(
        applicationName=application_name,
        deploymentGroupName=deployment_group_name,
        deploymentConfigName="CodeDeployDefault.ECSAllAtOnce",
        revision=_appspec_revision(replacement_td_arn),
    )["deploymentId"]
    ctx.on_cleanup(lambda: _stop_deployment_if_running(codedeploy, deployment_id))

    info = _await_deployment_terminal(ctx, codedeploy, deployment_id)
    assert info["status"] == "Succeeded", (
        f"deployment {deployment_id!r} reached terminal status {info['status']!r} "
        f"(errorInformation={info.get('errorInformation')!r}), expected 'Succeeded'"
    )
    assert info["deploymentConfigName"] == "CodeDeployDefault.ECSAllAtOnce", (
        f"deployment {deployment_id!r} ran under deploymentConfigName "
        f"{info['deploymentConfigName']!r}, expected 'CodeDeployDefault.ECSAllAtOnce'"
    )

    replacement_set = _await_primary_task_set(
        ctx, ecs, cluster_name, service_name, replacement_td_arn, 1
    )
    assert replacement_set["taskDefinition"] != origin_td_arn, (
        f"after the deployment succeeded, the PRIMARY task set still points at the "
        f"replaced revision {origin_td_arn!r}"
    )
    _await_alb_body(ctx, lb_dns_name, _REPLACEMENT_BODY)


# ===== helpers =====

def _remaining_budget(ctx, cap_s: float) -> float:
    """``cap_s``, bounded by the run's own remaining time less 5 s for its own failure message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_exhausted(ctx) -> bool:
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_until(ctx, probe: Callable[[], Any], predicate: Callable[[Any], bool], *,
                 timeout_s: float, interval_s: float = 5.0, description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if _budget_exhausted(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s (last={last!r})")


def _tagged(ctx, resource_type: str, kind: str) -> dict:
    return {
        "ResourceType": resource_type,
        "Tags": [{"Key": "Name", "Value": ctx.unique_name(f"sim2real-xsvc-{kind}-")}],
    }


def _provision_network(ctx, ec2) -> tuple:
    """A dedicated VPC with two public subnets (the ALB needs two AZs, and Fargate pulls its
    image over the internet gateway), an ALB security group admitting the runner's egress on
    port 80, and a task security group admitting only the ALB's security group on the
    container port."""
    vpc_id = ec2.create_vpc(
        CidrBlock="10.201.0.0/16", TagSpecifications=[_tagged(ctx, "vpc", "vpc")]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_networked(ec2, "delete_vpc", VpcId=vpc_id))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[_tagged(ctx, "internet-gateway", "igw")]
    )["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _delete_networked(ec2, "delete_internet_gateway", InternetGatewayId=igw_id))
    ctx.on_cleanup(lambda: _delete_networked(ec2, "detach_internet_gateway", InternetGatewayId=igw_id, VpcId=vpc_id))

    azs = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"][:2]
    ]
    assert len(azs) >= 2, f"region {ctx.region!r} offers fewer than 2 available AZs: {azs!r}"

    subnet_ids = []
    for i, az in enumerate(azs):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.201.{i}.0/24", AvailabilityZone=az,
            TagSpecifications=[_tagged(ctx, "subnet", f"subnet{i}")],
        )["Subnet"]["SubnetId"]
        ec2.modify_subnet_attribute(SubnetId=sid, MapPublicIpOnLaunch={"Value": True})
        ctx.on_cleanup(lambda sid=sid: _delete_networked(ec2, "delete_subnet", SubnetId=sid))
        subnet_ids.append(sid)

    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[_tagged(ctx, "route-table", "rt")]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_networked(ec2, "delete_route_table", RouteTableId=rt_id))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    for sid in subnet_ids:
        assoc_id = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=sid)["AssociationId"]
        ctx.on_cleanup(lambda assoc_id=assoc_id: ec2.disassociate_route_table(AssociationId=assoc_id))

    alb_sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-alb-sg-"),
        Description="sim2real codedeploy ecs blue/green: ALB ingress from the runner only",
        VpcId=vpc_id, TagSpecifications=[_tagged(ctx, "security-group", "alb-sg")],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_networked(ec2, "delete_security_group", GroupId=alb_sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=alb_sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
            "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()],
        }],
    )

    task_sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-task-sg-"),
        Description="sim2real codedeploy ecs blue/green: task ingress from the ALB only",
        VpcId=vpc_id, TagSpecifications=[_tagged(ctx, "security-group", "task-sg")],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_networked(ec2, "delete_security_group", GroupId=task_sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=task_sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": _CONTAINER_PORT, "ToPort": _CONTAINER_PORT,
            "UserIdGroupPairs": [{"GroupId": alb_sg_id}],
        }],
    )
    return vpc_id, subnet_ids, alb_sg_id, task_sg_id


def _provision_cluster(ctx, ecs) -> str:
    name = ctx.unique_name("sim2real-xsvc-cluster-")
    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(lambda: _delete_cluster_once_drained(ecs, name))
    return name


def _delete_cluster_once_drained(ecs, name: str, timeout_s: float = 240.0) -> None:
    """DeleteCluster races the service's async drain (its delete returns before the service and
    its tasks are gone), so retry ClusterContains* within a bounded window."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in ("ClusterContainsServicesException", "ClusterContainsTasksException"):
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"delete_cluster({name}): still draining after {timeout_s}s") from exc
            time.sleep(5)


def _register_task_definition(ctx, ecs, family: str, body: str) -> str:
    resp = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": _CONTAINER_NAME,
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "essential": True,
            "command": [
                "sh", "-c",
                f"mkdir -p /srv && echo -n {body} > /srv/index.html && cd /srv && "
                f"exec python3 -m http.server {_CONTAINER_PORT}",
            ],
            "portMappings": [{"containerPort": _CONTAINER_PORT, "protocol": "tcp"}],
            "healthCheck": {
                "command": [
                    "CMD-SHELL",
                    "python3 -c \"import sys, urllib.request; "
                    f"body = urllib.request.urlopen('http://localhost:{_CONTAINER_PORT}/', timeout=4).read(); "
                    f"sys.exit(0 if body == b'{body}' else 1)\"",
                ],
                "interval": 10, "timeout": 5, "retries": 3, "startPeriod": 30,
            },
        }],
    )
    task_def_arn = resp["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def_arn))
    return task_def_arn


def _retire_task_definition(ecs, task_def_arn: str) -> None:
    """A task definition revision deregisters to INACTIVE, then DeleteTaskDefinitions removes
    it; an already-removed revision is fine, any other failure raises."""
    try:
        described = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=task_def_arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[task_def_arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {task_def_arn} teardown failed: {failures}")


def _provision_target_groups(ctx, elbv2, vpc_id: str) -> tuple:
    def _make(suffix: str) -> tuple:
        name = ctx.unique_name(f"sim2real-xsvc-tg-{suffix}-")[:32].strip("-")
        arn = elbv2.create_target_group(
            Name=name, Protocol="HTTP", Port=_CONTAINER_PORT, VpcId=vpc_id, TargetType="ip",
            HealthCheckProtocol="HTTP", HealthCheckPath="/", HealthCheckIntervalSeconds=5,
            HealthCheckTimeoutSeconds=4, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
            Matcher={"HttpCode": "200"},
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(lambda: elbv2.delete_target_group(TargetGroupArn=arn))
        elbv2.modify_target_group_attributes(
            TargetGroupArn=arn,
            Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "10"}],
        )
        return name, arn

    origin_name, origin_arn = _make("origin")
    standby_name, standby_arn = _make("standby")
    return origin_name, origin_arn, standby_name, standby_arn


def _provision_load_balancer(ctx, elbv2, subnet_ids: list, alb_sg_id: str, origin_tg_arn: str) -> tuple:
    name = ctx.unique_name("sim2real-xsvc-alb-")[:32].strip("-")
    lb = elbv2.create_load_balancer(
        Name=name, Subnets=subnet_ids, SecurityGroups=[alb_sg_id],
        Type="application", Scheme="internet-facing",
    )["LoadBalancers"][0]
    lb_arn, lb_dns_name = lb["LoadBalancerArn"], lb["DNSName"]
    ctx.on_cleanup(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb_arn))
    _poll_until(
        ctx,
        lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"],
        lambda code: code == "active", timeout_s=_remaining_budget(ctx, 240.0), interval_s=5.0,
        description=f"load balancer {lb_arn} becoming active",
    )
    listener_arn = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": origin_tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: elbv2.delete_listener(ListenerArn=listener_arn))
    return lb_dns_name, listener_arn


def _provision_service(ctx, ecs, cluster: str, task_def_arn: str, subnet_ids: list,
                        task_sg_id: str, origin_tg_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-svc-")
    ecs.create_service(
        cluster=cluster,
        serviceName=name,
        taskDefinition=task_def_arn,
        desiredCount=1,
        launchType="FARGATE",
        deploymentController={"type": "CODE_DEPLOY"},
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnet_ids, "securityGroups": [task_sg_id], "assignPublicIp": "ENABLED",
        }},
        loadBalancers=[{
            "targetGroupArn": origin_tg_arn, "containerName": _CONTAINER_NAME,
            "containerPort": _CONTAINER_PORT,
        }],
        healthCheckGracePeriodSeconds=90,
    )
    ctx.on_cleanup(lambda: ecs.delete_service(cluster=cluster, service=name, force=True))
    return name


def _await_running_count(ctx, ecs, cluster: str, service: str, count: int, timeout_s: float = 360.0) -> None:
    def probe():
        return ecs.describe_services(cluster=cluster, services=[service])["services"][0]["runningCount"]

    _poll_until(ctx, probe, lambda rc: rc == count, timeout_s=_remaining_budget(ctx, timeout_s),
                interval_s=5.0, description=f"ECS service {service!r} runningCount=={count}")


def _await_targets_healthy(ctx, elbv2, tg_arn: str, count: int, timeout_s: float = 240.0) -> None:
    def probe():
        descs = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
        return [d["TargetHealth"]["State"] for d in descs]

    _poll_until(
        ctx, probe, lambda states: len(states) == count and all(s == "healthy" for s in states),
        timeout_s=_remaining_budget(ctx, timeout_s), interval_s=5.0,
        description=f"target group {tg_arn} has {count} healthy target(s)",
    )


def _await_primary_task_set(ctx, ecs, cluster: str, service: str, expected_td_arn: str,
                             expected_count: int, timeout_s: float = 420.0) -> dict:
    """The service's PRIMARY task set once it is the only one left and points at
    ``expected_td_arn``: the blue/green cutover both reroutes traffic and, with
    ``terminateBlueInstancesOnDeploymentSuccess`` set, retires the replaced task set, and both
    halves of that can lag a deployment's own terminal status."""
    def probe():
        return ecs.describe_services(cluster=cluster, services=[service])["services"][0]["taskSets"]

    def ready(sets: list) -> bool:
        if len(sets) != expected_count:
            return False
        primaries = [s for s in sets if s["status"] == "PRIMARY"]
        return len(primaries) == 1 and primaries[0]["taskDefinition"] == expected_td_arn

    sets = _poll_until(
        ctx, probe, ready, timeout_s=_remaining_budget(ctx, timeout_s), interval_s=5.0,
        description=(
            f"service {service!r} settling to {expected_count} task set(s) with a PRIMARY "
            f"pinned to {expected_td_arn!r}"
        ),
    )
    return next(s for s in sets if s["status"] == "PRIMARY")


def _await_alb_body(ctx, dns_name: str, expected_body: str, timeout_s: float = 120.0) -> None:
    """The ALB's response body at the listener's default rule, polled because a cutover's
    traffic shift and the ALB's own route propagation can trail a deployment's terminal status."""
    url = ctx.endpoint_url(f"http://{dns_name}") + "/"

    def probe() -> str:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return resp.read().decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            return ""

    _poll_until(
        ctx, probe, lambda body: body == expected_body,
        timeout_s=_remaining_budget(ctx, timeout_s), interval_s=3.0,
        description=f"ALB at {dns_name!r} serving body {expected_body!r}",
    )


def _provision_codedeploy_role(ctx, iam) -> str:
    role_name = ctx.unique_name("sim2real-xsvc-cd-role-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codedeploy.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust, Path="/sim2real/",
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/AWSCodeDeployRoleForECS"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn))
    return role_arn


def _provision_application(ctx, codedeploy) -> str:
    name = ctx.unique_name("sim2real-xsvc-app-")
    codedeploy.create_application(applicationName=name, computePlatform="ECS")
    ctx.on_cleanup(lambda: codedeploy.delete_application(applicationName=name))
    return name


def _provision_deployment_group(ctx, codedeploy, application_name: str, role_arn: str, *,
                                 cluster: str, service_name: str, origin_tg_name: str,
                                 standby_tg_name: str, listener_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-dg-")
    kwargs = dict(
        applicationName=application_name,
        deploymentGroupName=name,
        serviceRoleArn=role_arn,
        deploymentStyle={"deploymentType": "BLUE_GREEN", "deploymentOption": "WITH_TRAFFIC_CONTROL"},
        ecsServices=[{"serviceName": service_name, "clusterName": cluster}],
        loadBalancerInfo={"targetGroupPairInfoList": [{
            "targetGroups": [{"name": origin_tg_name}, {"name": standby_tg_name}],
            "prodTrafficRoute": {"listenerArns": [listener_arn]},
        }]},
        blueGreenDeploymentConfiguration={
            "terminateBlueInstancesOnDeploymentSuccess": {
                "action": "TERMINATE", "terminationWaitTimeInMinutes": 0,
            },
            "deploymentReadyOption": {"actionOnTimeout": "CONTINUE_DEPLOYMENT"},
        },
    )
    # A freshly-minted service role is not immediately assumable: CreateDeploymentGroup can
    # reject an otherwise-valid request with InvalidRoleException until the trust propagates.
    deadline = time.monotonic() + 90
    while True:
        try:
            codedeploy.create_deployment_group(**kwargs)
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidRoleException" or \
                    time.monotonic() >= deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: codedeploy.delete_deployment_group(
        applicationName=application_name, deploymentGroupName=name,
    ))
    return name


def _appspec_revision(task_def_arn: str) -> dict:
    content = json.dumps({
        "version": 0.0,
        "Resources": [{
            "TargetService": {
                "Type": "AWS::ECS::Service",
                "Properties": {
                    "TaskDefinition": task_def_arn,
                    "LoadBalancerInfo": {
                        "ContainerName": _CONTAINER_NAME, "ContainerPort": _CONTAINER_PORT,
                    },
                },
            },
        }],
    })
    return {"revisionType": "AppSpecContent", "appSpecContent": {"content": content}}


def _await_deployment_terminal(ctx, codedeploy, deployment_id: str, timeout_s: float = 900.0) -> dict:
    def probe():
        return codedeploy.get_deployment(deploymentId=deployment_id)["deploymentInfo"]

    return _poll_until(
        ctx, probe, lambda info: info.get("status") in _TERMINAL,
        timeout_s=_remaining_budget(ctx, timeout_s), interval_s=10.0,
        description=f"deployment {deployment_id} reaching a terminal status",
    )


def _stop_deployment_if_running(codedeploy, deployment_id: str) -> None:
    """Stop a deployment the check left in flight; one that already finished is not a failure."""
    try:
        codedeploy.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=False)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DeploymentAlreadyCompletedException":
            raise


_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_TEARDOWN_DEADLINES: dict = {}
_NET_TEARDOWN_S = 630.0


def _delete_networked(client, op: str, **ident) -> None:
    """A VPC-attached resource (an ALB or Fargate task's ENI) releases asynchronously after its
    owner deletes, so a subnet/security-group/VPC delete can see DependencyViolation for a while
    after that owner is already gone; wait for its ENIs, bounded, then retry the delete."""
    held = _NET_TEARDOWN_DEADLINES.get(id(client))
    if held is None:
        held = _NET_TEARDOWN_DEADLINES[id(client)] = time.monotonic() + _NET_TEARDOWN_S
    deadline = held
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _attached_enis(client, flt) and time.monotonic() < deadline:
        time.sleep(5)
    while True:
        try:
            getattr(client, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                    f"ENIs still attached: {_attached_enis(client, flt)}"
                ) from exc
            time.sleep(5)


def _attached_enis(client, flt: list) -> list:
    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except ClientError:
        return []
    return [e["NetworkInterfaceId"] for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
