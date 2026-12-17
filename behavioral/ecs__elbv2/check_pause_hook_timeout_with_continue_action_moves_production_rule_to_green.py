"""pause-hook-timeout-with-continue-action-moves-production-rule-to-green."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-hook-timeout-with-continue-action-moves-production-rule-to-green"
GROUP = "deployment-hooks"
SERVICES = ["ecs", "elbv2"]

# AWS-published Amazon Linux 2023, pinned by digest; its python3 serves the health check.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PORT = 8000
_TIMEOUT_MIN = 1
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]
_TERMINAL = ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED")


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


def _poll(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``, backing off from 1 s; raise with the last value on timeout."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(20.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget:.0f}s for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)


def _held_delete(fn, attempts: int = 10) -> None:
    """A delete that a detaching network interface or listener can hold briefly, with bounded backoff."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _rule_weights(elbv2, rule_arn: str) -> dict[str, int]:
    actions = elbv2.describe_rules(RuleArns=[rule_arn])["Rules"][0]["Actions"]
    forward = [a for a in actions if a["Type"] == "forward"]
    assert len(forward) == 1, f"the production rule has {len(forward)} forward actions"
    return {g["TargetGroupArn"]: g.get("Weight", 1) for g in forward[0]["ForwardConfig"]["TargetGroups"]}


def _healthy(elbv2, tg_arn: str) -> set[str]:
    rows = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {r["Target"]["Id"] for r in rows if r["TargetHealth"]["State"] == "healthy"}


def _running_ips(ecs, cluster: str, service: str, td_arn: str) -> set[str]:
    arns = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING")["taskArns"]
    ips: set[str] = set()
    if not arns:
        return ips
    for task in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]:
        if task["taskDefinitionArn"] != td_arn or task["lastStatus"] != "RUNNING":
            continue
        for attachment in task.get("attachments", []):
            ips.update(d["value"] for d in attachment.get("details", []) if d["name"] == "privateIPv4Address")
    return ips


def _deployments(ecs, cluster: str, service: str) -> list[str]:
    return [d["serviceDeploymentArn"]
            for d in ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]]


def _deployment(ecs, arn: str) -> dict:
    return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]


# timing:real-time — lease: 60 s https://docs.aws.amazon.com/AmazonECS/latest/developerguide/pause-lifecycle-hooks.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A BLUE_GREEN deployment paused by a hook whose timeout action is CONTINUE, never answered with
    ContinueServiceDeployment, proceeds once the timeout passes: it ends SUCCESSFUL and the production
    listener rule sends all its weight to the target group serving the green tasks.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/pause-lifecycle-hooks.html
    """
    ec2, elbv2, ecs, iam = ctx.client("ec2"), ctx.client("elbv2"), ctx.client("ecs"), ctx.client("iam")
    net = ctx.network()
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"the network offers {len(net.subnet_ids)} subnet(s); two are needed"

    def _group(prefix: str) -> str:
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(prefix), Description="sim2real pause hook timeout", VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
        )["GroupId"]
        ctx.on_cleanup(lambda g=gid: _held_delete(lambda: ec2.delete_security_group(GroupId=g)))
        return gid

    lb_sg = _group("sim2real-phto-lb-")
    task_sg = _group("sim2real-phto-task-")
    ec2.authorize_security_group_ingress(GroupId=task_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT, "UserIdGroupPairs": [{"GroupId": lb_sg}],
    }])

    lb_arn = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-phto-")[:32], Subnets=subnets, SecurityGroups=[lb_sg],
        Scheme="internal", Type="application", Tags=_TAGS,
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def _drop_lb() -> None:
        _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb_arn), "LoadBalancerNotFound")()
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(_drop_lb)

    groups = []
    for side in ("one", "two"):
        tg = elbv2.create_target_group(
            Name=ctx.unique_name(f"sim2real-phto{side}-")[:32], Protocol="HTTP", Port=_PORT, VpcId=net.vpc_id,
            TargetType="ip", HealthCheckPath="/", HealthCheckIntervalSeconds=5, HealthCheckTimeoutSeconds=2,
            HealthyThresholdCount=2, UnhealthyThresholdCount=2, Tags=_TAGS,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(lambda t=tg: _held_delete(lambda: elbv2.delete_target_group(TargetGroupArn=t)))
        elbv2.modify_target_group_attributes(
            TargetGroupArn=tg, Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "0"}])
        groups.append(tg)

    listener = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=_PORT, Tags=_TAGS,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "503"}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    rule = elbv2.create_rule(
        ListenerArn=listener, Priority=10, Tags=_TAGS,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
        Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
            {"TargetGroupArn": groups[0], "Weight": 100}, {"TargetGroupArn": groups[1], "Weight": 0}]}}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_rule(RuleArn=rule), "RuleNotFound"))

    role = ctx.unique_name("sim2real-phto-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role, Tags=_TAGS,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]

    def _drop_role() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="traffic-shift"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=role, PolicyName="traffic-shift", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": [
                "elasticloadbalancing:DescribeListeners", "elasticloadbalancing:DescribeRules",
                "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetHealth"]},
            {"Effect": "Allow", "Resource": groups, "Action": [
                "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets"]},
            {"Effect": "Allow", "Resource": rule, "Action": "elasticloadbalancing:ModifyRule"},
            {"Effect": "Allow", "Resource": listener, "Action": "elasticloadbalancing:ModifyListener"},
        ],
    }))

    cluster = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-phto-"), tags=_ECS_TAGS)["cluster"]["clusterName"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-phto-td-")

    def _revision(label: str) -> str:
        arn = ecs.register_task_definition(
            family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
            tags=_ECS_TAGS,
            containerDefinitions=[{
                "name": "site", "image": _IMAGE, "essential": True,
                "portMappings": [{"containerPort": _PORT, "protocol": "tcp"}],
                "environment": [{"name": "REVISION_LABEL", "value": label}],
                "entryPoint": ["/bin/sh", "-c"], "command": [f"exec python3 -m http.server {_PORT}"],
            }],
        )["taskDefinition"]["taskDefinitionArn"]

        def _drop(a=arn) -> None:
            _teardown(lambda: ecs.deregister_task_definition(taskDefinition=a), "ClientException")()
            _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[a]), "ClientException")()

        ctx.on_cleanup(_drop)
        return arn

    blue_td, green_td = _revision("blue"), _revision("green")

    service = ctx.unique_name("sim2real-phto-svc-")
    lbs = [{"targetGroupArn": groups[0], "containerName": "site", "containerPort": _PORT,
            "advancedConfiguration": {"alternateTargetGroupArn": groups[1], "productionListenerRule": rule,
                                      "roleArn": role_arn}}]
    for attempt in range(10):
        try:
            ecs.create_service(
                cluster=cluster, serviceName=service, taskDefinition=blue_td, desiredCount=1, launchType="FARGATE",
                networkConfiguration={"awsvpcConfiguration": {
                    "subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "ENABLED"}},
                loadBalancers=lbs, tags=_ECS_TAGS,
                deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The role created moments ago may not be usable by ECS until IAM propagates it.
            if err["Code"] != "InvalidParameterException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    def _drop_service() -> None:
        _teardown(lambda: ecs.delete_service(cluster=cluster, service=service, force=True),
                  "ServiceNotFoundException")()
        _poll(ctx, lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
              lambda s: not s or s[0]["status"] == "INACTIVE", "the service to read INACTIVE", 420)
        _poll(ctx, lambda: ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"],
              lambda arns: not arns, "the cluster's tasks to stop", 300)

    ctx.on_cleanup(_drop_service)

    first = _poll(ctx, lambda: _deployments(ecs, cluster, service), bool, "the first deployment to list", 120)[0]
    initial = _poll(ctx, lambda: _deployment(ecs, first), lambda d: d["status"] in _TERMINAL,
                    "the first deployment to end", 900)
    assert initial["status"] == "SUCCESSFUL", f"the first deployment ended {initial['status']!r}"
    blue_ips = _poll(ctx, lambda: _running_ips(ecs, cluster, service, blue_td), lambda s: len(s) == 1,
                     "one running blue task", 300)
    blue_tg = [tg for tg in groups if blue_ips <= _healthy(elbv2, tg)]
    assert len(blue_tg) == 1, f"the blue task is healthy in {len(blue_tg)} target groups, expected 1"
    blue_tg = blue_tg[0]
    green_tg = groups[1] if blue_tg == groups[0] else groups[0]
    assert _rule_weights(elbv2, rule) == {blue_tg: 100, green_tg: 0}, "before the update production is not wholly blue"

    started = time.monotonic()
    ecs.update_service(
        cluster=cluster, service=service, taskDefinition=green_td,
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [{
            "targetType": "PAUSE", "lifecycleStages": ["PRE_SCALE_UP"],
            "timeoutConfiguration": {"timeoutInMinutes": _TIMEOUT_MIN, "action": "CONTINUE"},
        }]},
    )
    second = _poll(ctx, lambda: [a for a in _deployments(ecs, cluster, service) if a != first], bool,
                   "the update's deployment to list", 120)[0]
    final = _poll(ctx, lambda: _deployment(ecs, second), lambda d: d["status"] in _TERMINAL,
                  "the paused deployment to end on its own", 1200)
    elapsed = time.monotonic() - started
    assert final["status"] == "SUCCESSFUL", (
        f"with no ContinueServiceDeployment call the deployment ended {final['status']!r}, expected 'SUCCESSFUL' "
        "from the hook's CONTINUE timeout action"
    )
    # elapsed-bound: the hook's documented timeout holds the deployment for at least its configured minute.
    assert elapsed >= _TIMEOUT_MIN * 60, f"the deployment finished {elapsed:.0f}s after the update, inside the hook's timeout"

    green_ips = _poll(ctx, lambda: _running_ips(ecs, cluster, service, green_td), lambda s: len(s) == 1,
                      "one running green task", 300)
    assert green_ips <= _healthy(elbv2, green_tg), "the green task is not healthy in the alternate target group"
    weights = _rule_weights(elbv2, rule)
    assert weights == {blue_tg: 0, green_tg: 100}, (
        f"after the timeout continued the deployment the production rule weights read blue={weights.get(blue_tg)!r} "
        f"green={weights.get(green_tg)!r}, expected 0 and 100"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
