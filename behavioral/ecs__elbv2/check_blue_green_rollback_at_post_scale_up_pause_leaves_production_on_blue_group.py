"""blue-green-rollback-at-post-scale-up-pause-leaves-production-on-blue-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-rollback-at-post-scale-up-pause-leaves-production-on-blue-group"
GROUP = "blue-green-traffic"
SERVICES = ["ecs", "elbv2"]

# AWS-published Amazon Linux 2023 image list, pinned by digest; it ships python3.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PORT = 80
_CONTAINER = "web"
_TAG = [{"Key": "sim2real", "Value": CHECK}]

# The load-balancer actions ECS documents for its blue/green infrastructure role.
_ELB_READS = [
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:DescribeTargetGroups",
    "elasticloadbalancing:DescribeTargetHealth",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, *, what: str, timeout_s: float = 600.0, interval_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    budget = timeout_s if left is None else min(timeout_s, max(left - 30.0, 1.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _retry_dependency(fn, *, attempts: int = 10, first_s: float = 2.0) -> None:
    """Run a delete that a still-detaching network interface can hold, with bounded backoff."""
    delay = first_s
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("InvalidGroup.NotFound", "TargetGroupNotFound"):
                return
            if code not in ("DependencyViolation", "ResourceInUse") or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _infra_role(ctx, iam, tg_arns: list[str], rule_arn: str, listener_arn: str) -> str:
    """A role ECS assumes to move targets and listener weights, scoped to this check's ELB."""
    name = ctx.unique_name("sim2real-xsvc-bgrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def _drop() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="elb"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": _ELB_READS, "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets"],
                "Resource": tg_arns,
            },
            {"Effect": "Allow", "Action": "elasticloadbalancing:ModifyRule", "Resource": rule_arn},
            {"Effect": "Allow", "Action": "elasticloadbalancing:ModifyListener", "Resource": listener_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="elb", PolicyDocument=json.dumps(policy))
    return arn


def _weights(elbv2, rule_arn: str) -> dict[str, int]:
    """Target group ARN to weight on the forward action of ``rule_arn``."""
    rule = elbv2.describe_rules(RuleArns=[rule_arn])["Rules"][0]
    forwards = [a for a in rule["Actions"] if a["Type"] == "forward"]
    assert len(forwards) == 1, f"rule carries {len(forwards)} forward actions: {rule['Actions']!r}"
    groups = forwards[0]["ForwardConfig"]["TargetGroups"]
    return {g["TargetGroupArn"]: g.get("Weight", 1) for g in groups}


def _target_ips(elbv2, tg_arn: str) -> set[str]:
    """The IP targets ``tg_arn`` holds, whatever their health."""
    descs = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {d["Target"]["Id"] for d in descs if d["TargetHealth"]["State"] != "draining"}


def _healthy_ips(elbv2, tg_arn: str) -> set[str]:
    descs = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {d["Target"]["Id"] for d in descs if d["TargetHealth"]["State"] == "healthy"}


def _task_ips(ecs, cluster: str, service: str, td_arn: str) -> set[str]:
    """Private IPs of the running tasks of ``service`` that run revision ``td_arn``."""
    arns = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING")["taskArns"]
    if not arns:
        return set()
    ips = set()
    for task in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]:
        if task["taskDefinitionArn"] != td_arn or task["lastStatus"] != "RUNNING":
            continue
        for att in task.get("attachments", []):
            for kv in att.get("details", []):
                if kv["name"] == "privateIPv4Address":
                    ips.add(kv["value"])
    return ips


def _register(ctx, ecs, family: str, marker: str) -> str:
    container = {
        "name": _CONTAINER,
        "image": _IMAGE,
        "essential": True,
        "portMappings": [{"containerPort": _PORT, "protocol": "tcp"}],
        "environment": [{"name": "REVISION_MARKER", "value": marker}],
        "entryPoint": ["/bin/sh", "-c"],
        "command": [f"exec python3 -m http.server {_PORT}"],
    }
    arn = ecs.register_task_definition(
        family=family,
        containerDefinitions=[container],
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop(a=arn) -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=a), "ClientException")()
        ecs.delete_task_definitions(taskDefinitions=[a])

    ctx.on_cleanup(_drop)
    return arn


def _delete_service(ctx, ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until it is INACTIVE with no task left running."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotFoundException":
            raise
    _wait_for(
        ctx,
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda svcs: not svcs or svcs[0]["status"] == "INACTIVE",
        what="service INACTIVE",
        timeout_s=420,
    )
    _wait_for(
        ctx,
        lambda: ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"],
        lambda arns: not arns,
        what="no running task in the cluster",
        timeout_s=300,
    )


def _deployment(ecs, arn: str) -> dict:
    return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]


def _latest_deployment_arn(ecs, cluster: str, service: str, exclude: set[str]) -> str | None:
    deps = ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]
    fresh = [d["serviceDeploymentArn"] for d in deps if d["serviceDeploymentArn"] not in exclude]
    return fresh[0] if fresh else None


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Rolling back a BLUE_GREEN deployment paused after scale-up never moves production weight
    off the blue target group: the rule ends as it began, the green task leaves the alternate
    group, and the service runs the blue revision again.
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()
    vpc = net.vpc_id
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"the network offers {len(net.subnet_ids)} subnets, need 2"

    def _sg(prefix: str) -> str:
        name = ctx.unique_name(prefix)
        gid = ec2.create_security_group(
            GroupName=name,
            Description="sim2real blue/green check",
            VpcId=vpc,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
        )["GroupId"]
        ctx.on_cleanup(lambda g=gid: _retry_dependency(lambda: ec2.delete_security_group(GroupId=g)))
        return gid

    alb_sg = _sg("sim2real-xsvc-bg-alb-")
    task_sg = _sg("sim2real-xsvc-bg-task-")
    ec2.authorize_security_group_ingress(
        GroupId=task_sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT, "UserIdGroupPairs": [{"GroupId": alb_sg}]}
        ],
    )

    lb_name = ctx.unique_name("sim2real-bg-")[:32]
    lb_arn = elbv2.create_load_balancer(
        Name=lb_name, Subnets=subnets, SecurityGroups=[alb_sg], Scheme="internal",
        Type="application", Tags=_TAG,
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def _drop_lb() -> None:
        _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb_arn), "LoadBalancerNotFound")()
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    ctx.on_cleanup(_drop_lb)

    tgs = []
    for label in ("a", "b"):
        tg = elbv2.create_target_group(
            Name=ctx.unique_name(f"sim2real-bg{label}-")[:32], Protocol="HTTP", Port=_PORT, VpcId=vpc,
            TargetType="ip", HealthCheckPath="/", HealthCheckIntervalSeconds=5,
            HealthCheckTimeoutSeconds=2, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
            Tags=_TAG,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(lambda t=tg: _retry_dependency(lambda: elbv2.delete_target_group(TargetGroupArn=t)))
        elbv2.modify_target_group_attributes(
            TargetGroupArn=tg, Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "0"}]
        )
        tgs.append(tg)
    primary, alternate = tgs

    listener = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=_PORT,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}],
        Tags=_TAG,
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    rule = elbv2.create_rule(
        ListenerArn=listener, Priority=1,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
        Actions=[{
            "Type": "forward",
            "ForwardConfig": {"TargetGroups": [
                {"TargetGroupArn": primary, "Weight": 100},
                {"TargetGroupArn": alternate, "Weight": 0},
            ]},
        }],
        Tags=_TAG,
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_rule(RuleArn=rule), "RuleNotFound"))

    role_arn = _infra_role(ctx, iam, tgs, rule, listener)

    cluster = ecs.create_cluster(
        clusterName=ctx.unique_name("sim2real-xsvc-bg-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterName"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-xsvc-bg-td-")
    blue_td = _register(ctx, ecs, family, "blue")
    green_td = _register(ctx, ecs, family, "green")

    service = ctx.unique_name("sim2real-bg-svc-")
    lb_cfg = [{
        "targetGroupArn": primary,
        "containerName": _CONTAINER,
        "containerPort": _PORT,
        "advancedConfiguration": {
            "alternateTargetGroupArn": alternate,
            "productionListenerRule": rule,
            "roleArn": role_arn,
        },
    }]
    net_cfg = {"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "ENABLED"}}

    # The first use of the new role can race its propagation to ECS.
    for attempt in range(10):
        try:
            ecs.create_service(
                cluster=cluster, serviceName=service, taskDefinition=blue_td, desiredCount=1,
                launchType="FARGATE", networkConfiguration=net_cfg, loadBalancers=lb_cfg,
                deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            if "role" not in exc.response["Error"]["Message"].lower():
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _delete_service(ctx, ecs, cluster, service))

    first = _wait_for(
        ctx, lambda: _latest_deployment_arn(ecs, cluster, service, set()), bool,
        what="the service's first deployment listed", timeout_s=120,
    )
    done = _wait_for(
        ctx, lambda: _deployment(ecs, first), lambda d: d["status"] in ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"),
        what="the first deployment terminal", timeout_s=900,
    )
    assert done["status"] == "SUCCESSFUL", f"the first deployment ended {done['status']!r}: {done.get('statusReason')!r}"

    blue_ips = _wait_for(
        ctx, lambda: _task_ips(ecs, cluster, service, blue_td), lambda s: len(s) == 1,
        what="one running blue task", timeout_s=300,
    )
    groups = {tg: _healthy_ips(elbv2, tg) for tg in tgs}
    blue_group = [tg for tg, ips in groups.items() if blue_ips <= ips]
    assert len(blue_group) == 1, (
        f"the blue task should be healthy in exactly one target group; healthy counts {[len(v) for v in groups.values()]}"
    )
    blue_tg = blue_group[0]
    green_tg = alternate if blue_tg == primary else primary
    before = _weights(elbv2, rule)
    assert before == {blue_tg: 100, green_tg: 0}, (
        f"after the first deployment the production rule should send 100 to the blue group and 0 to "
        f"the other; weights by role were blue={before.get(blue_tg)!r} other={before.get(green_tg)!r}"
    )

    ecs.update_service(
        cluster=cluster, service=service, taskDefinition=green_td,
        deploymentConfiguration={
            "strategy": "BLUE_GREEN",
            "bakeTimeInMinutes": 0,
            "lifecycleHooks": [{
                "targetType": "PAUSE",
                "lifecycleStages": ["POST_SCALE_UP"],
                "timeoutConfiguration": {"timeoutInMinutes": 15, "action": "ROLLBACK"},
            }],
        },
    )
    second = _wait_for(
        ctx, lambda: _latest_deployment_arn(ecs, cluster, service, {first}), bool,
        what="the update's deployment listed", timeout_s=120,
    )

    def _awaiting(dep: dict):
        hooks = [h for h in dep.get("lifecycleHookDetails", []) if h.get("status") == "AWAITING_ACTION"]
        return hooks[0] if hooks else None

    paused = _wait_for(
        ctx, lambda: _deployment(ecs, second),
        lambda d: _awaiting(d) is not None or d["status"] not in ("PENDING", "IN_PROGRESS"),
        what="the deployment paused at its hook", timeout_s=600,
    )
    hook = _awaiting(paused)
    assert hook is not None, f"the deployment ended {paused['status']!r} without pausing at POST_SCALE_UP"
    assert paused["lifecycleStage"] == "POST_SCALE_UP", f"paused at stage {paused.get('lifecycleStage')!r}"

    green_ips = _wait_for(
        ctx, lambda: _task_ips(ecs, cluster, service, green_td), lambda s: len(s) == 1,
        what="one running green task while paused", timeout_s=300,
    )
    held = _weights(elbv2, rule)
    assert held == {blue_tg: 100, green_tg: 0}, (
        f"paused after scale-up, production weight should stay 100 on the blue group; "
        f"weights by role were blue={held.get(blue_tg)!r} other={held.get(green_tg)!r}"
    )
    in_green = _wait_for(
        ctx, lambda: _target_ips(elbv2, green_tg), lambda s: green_ips <= s,
        what="the green task registered in the group not serving production", timeout_s=300,
    )
    assert not (blue_ips & in_green), "the blue task is registered in the green task's group"
    assert blue_ips <= _target_ips(elbv2, blue_tg), "the blue task left the production group before the shift"
    assert not (green_ips & _target_ips(elbv2, blue_tg)), "the green task was registered in the production group"

    ecs.continue_service_deployment(serviceDeploymentArn=second, hookId=hook["hookId"], action="ROLLBACK")
    final = _wait_for(
        ctx, lambda: _deployment(ecs, second),
        lambda d: d["status"] in ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"),
        what="the rolled-back deployment terminal", timeout_s=900,
    )
    assert final["status"] == "ROLLBACK_SUCCESSFUL", (
        f"the rolled-back deployment ended {final['status']!r}, expected 'ROLLBACK_SUCCESSFUL'"
    )
    rb = final.get("rollback") or {}
    assert rb.get("serviceRevisionArn"), "the rolled-back deployment reports no rollback service revision"
    rb_rev = ecs.describe_service_revisions(serviceRevisionArns=[rb["serviceRevisionArn"]])["serviceRevisions"]
    assert [r["taskDefinition"] == blue_td for r in rb_rev] == [True], (
        "the service revision the rollback deployed should run the blue task definition"
    )
    # A guard that the rollback shifted no weight; the rollback itself is graded above and below.
    after = _weights(elbv2, rule)
    assert after == {blue_tg: 100, green_tg: 0}, (
        f"after the rollback the production rule should still send 100 to the blue group; "
        f"weights by role were blue={after.get(blue_tg)!r} other={after.get(green_tg)!r}"
    )
    left = _wait_for(
        ctx, lambda: _target_ips(elbv2, green_tg), lambda s: not (green_ips & s),
        what="the green task gone from its group", timeout_s=300,
    )
    assert not (green_ips & left), "the green task is still registered after the rollback"
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    assert svc["taskDefinition"] == blue_td, "after the rollback the service no longer runs the blue revision"
    still = _healthy_ips(elbv2, blue_tg)
    assert blue_ips <= still, f"the blue task is no longer healthy in the production group: {len(still)} healthy"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
