"""one-container-registers-in-two-target-groups-on-its-two-ports."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-container-registers-in-two-target-groups-on-its-two-ports"
GROUP = "load-balancing"
SERVICES = ["ecs", "elbv2"]

# AWS-published Lambda Python base image pinned by digest; its own python3 serves HTTP.
_IMAGE = (
    "public.ecr.aws/lambda/python@sha256:"
    "8db2690e9a260d64a6f8ef1028aab8ffe172ebab52b8ba46bb70dfe08c023727"
)
_CONTAINER = "web"
_PORT_A = 8000
_PORT_B = 8001
# Fargate placement, image pull and two health-check rounds each take minutes.
_TASK_WAIT_S = 600
_TARGET_WAIT_S = 300
_SERVE = f"python3 -m http.server {_PORT_A} & exec python3 -m http.server {_PORT_B}"


def _poll(read, what: str, budget_s: float):
    """Return read()'s first truthy answer, reading first and every 2 s; raise at the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _gone(undo, *not_found: str):
    """A cleanup that runs undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _delete_group(ec2, group_id: str) -> None:
    """Delete a security group, backing off while released network interfaces still hold it."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _retire_service(ecs, cluster: str, service: str, budget_s: float) -> None:
    """Scale the service to zero, delete it, and wait until it is inactive with no task left."""
    try:
        ecs.update_service(cluster=cluster, service=service, desiredCount=0)
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise

    def settled():
        svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
        inactive = not svc or svc[0]["status"] == "INACTIVE"
        live = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
        arns = ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
        stopping = [
            t for t in (ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"] if arns else [])
            if t["lastStatus"] != "STOPPED"
        ]
        return inactive and not live and not stopping

    _poll(settled, f"service {service} to drain", budget_s)


def _delete_load_balancer(elbv2, arn: str, budget_s: float) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)

    def absent():
        try:
            elbv2.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _poll(absent, "the load balancer to be deleted", budget_s)


def _targets(elbv2, tg_arn: str) -> list[dict]:
    return elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A service listing one container twice under loadBalancers, each with its own port and
    target group, registers its task's address in both groups, each on its own port, both
    healthy, and scaling to zero removes the task from both groups.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/register-multiple-targetgroups.html
    """
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    vpc_id = net.vpc_id
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnets; two zones are needed"

    base = ctx.unique_name("sim2real-xsvc-")
    tag_ec2 = [{"Key": "sim2real", "Value": CHECK}]
    tag_ecs = [{"key": "sim2real", "value": CHECK}]

    lb_sg = ec2.create_security_group(
        GroupName=f"{base}-lb", Description="sim2real load balancer group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_ec2}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=lb_sg: _delete_group(ec2, g))

    task_sg = ec2.create_security_group(
        GroupName=f"{base}-task", Description="sim2real task group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_ec2}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=task_sg: _delete_group(ec2, g))
    # Only the load balancer's own group reaches the two container ports.
    ec2.authorize_security_group_ingress(
        GroupId=task_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _PORT_A, "ToPort": _PORT_B,
                        "UserIdGroupPairs": [{"GroupId": lb_sg}]}],
    )

    lb_arn = elbv2.create_load_balancer(
        Name=base, Subnets=subnets, SecurityGroups=[lb_sg], Scheme="internal",
        Type="application", Tags=tag_ec2,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=lb_arn: _delete_load_balancer(elbv2, a, 300))

    groups = {}
    for suffix, port in (("a", _PORT_A), ("b", _PORT_B)):
        tg = elbv2.create_target_group(
            Name=f"{base}-{suffix}", Protocol="HTTP", Port=port, VpcId=vpc_id, TargetType="ip",
            HealthCheckPath="/", HealthCheckIntervalSeconds=10, HealthCheckTimeoutSeconds=5,
            HealthyThresholdCount=2, Tags=tag_ec2,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_gone(lambda a=tg: elbv2.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
        # No drain hold, so a stopped task leaves the group at once.
        elbv2.modify_target_group_attributes(
            TargetGroupArn=tg,
            Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "0"}],
        )
        groups[port] = tg

    for listen_port, port in ((80, _PORT_A), (8080, _PORT_B)):
        listener = elbv2.create_listener(
            LoadBalancerArn=lb_arn, Protocol="HTTP", Port=listen_port,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": groups[port]}], Tags=tag_ec2,
        )["Listeners"][0]["ListenerArn"]
        ctx.on_cleanup(_gone(lambda a=listener: elbv2.delete_listener(ListenerArn=a),
                             "ListenerNotFound"))

    cluster = ecs.create_cluster(clusterName=base, tags=tag_ecs)["cluster"]["clusterArn"]
    ctx.on_cleanup(_gone(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=base, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=tag_ecs,
        containerDefinitions=[{
            "name": _CONTAINER, "image": _IMAGE, "essential": True,
            "entryPoint": ["/bin/sh", "-c"], "command": [_SERVE],
            "portMappings": [{"containerPort": _PORT_A, "protocol": "tcp"},
                             {"containerPort": _PORT_B, "protocol": "tcp"}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_task_definition(arn=td):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_task_definition)

    bindings = [
        {"targetGroupArn": groups[_PORT_A], "containerName": _CONTAINER, "containerPort": _PORT_A},
        {"targetGroupArn": groups[_PORT_B], "containerName": _CONTAINER, "containerPort": _PORT_B},
    ]
    service = f"{base}-svc"
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td, desiredCount=1,
        launchType="FARGATE", loadBalancers=bindings, healthCheckGracePeriodSeconds=60,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "ENABLED"}},
        tags=tag_ecs,
    )
    ctx.on_cleanup(lambda c=cluster, s=service: _retire_service(ecs, c, s, 420))

    described = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    echoed = sorted((b["targetGroupArn"], b["containerName"], b["containerPort"])
                    for b in described["loadBalancers"])
    wanted = sorted((b["targetGroupArn"], b["containerName"], b["containerPort"]) for b in bindings)
    assert echoed == wanted, f"the service holds load balancer bindings {echoed!r}, sent {wanted!r}"

    def first_settled_task():
        # The first task that runs, or the first one that stopped, whichever comes first.
        stopped = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="STOPPED")["taskArns"]
        live = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING")["taskArns"]
        arns = (live + stopped)[:100]
        if not arns:
            return None
        rows = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
        done = [t for t in rows if t["lastStatus"] in ("RUNNING", "STOPPED")]
        return sorted(done, key=lambda t: t["lastStatus"])[0] if done else None

    task = _poll(first_settled_task, "the service's task to run",
                 min(_TASK_WAIT_S, ctx.time_left() - 60))
    assert task["lastStatus"] == "RUNNING", (
        f"the service's task stopped instead of running: {task.get('stoppedReason')!r}, "
        f"containers {[(c['name'], c.get('exitCode'), c.get('reason')) for c in task['containers']]!r}"
    )
    addresses = [d["value"] for a in task["attachments"] for d in a["details"]
                 if d["name"] == "privateIPv4Address"]
    assert len(addresses) == 1, f"the running task reports addresses {addresses!r}, expected one"
    address = addresses[0]

    def both_healthy():
        seen = {port: _targets(elbv2, tg) for port, tg in groups.items()}
        ok = all(any(t["Target"]["Id"] == address and t["TargetHealth"]["State"] == "healthy"
                     for t in rows) for rows in seen.values())
        return seen if ok else None

    seen = _poll(both_healthy, "the task to turn healthy in both target groups",
                 min(_TARGET_WAIT_S, ctx.time_left() - 60))
    for port, rows in seen.items():
        registered = sorted((t["Target"]["Id"], t["Target"]["Port"]) for t in rows)
        assert registered == [(address, port)], (
            f"the group bound to container port {port} holds {registered!r}, "
            f"expected only the task's address on port {port}"
        )

    ecs.update_service(cluster=cluster, service=service, desiredCount=0)

    def both_empty():
        return all(not _targets(elbv2, tg) for tg in groups.values())

    _poll(both_empty, "both target groups to drop the task after scaling to zero",
          min(_TARGET_WAIT_S, ctx.time_left() - 60))
    for port, tg in groups.items():
        left = _targets(elbv2, tg)
        assert left == [], f"the group bound to port {port} still lists {len(left)} target(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
