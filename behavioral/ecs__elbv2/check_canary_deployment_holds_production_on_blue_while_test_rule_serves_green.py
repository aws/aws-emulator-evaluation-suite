"""canary-deployment-holds-production-on-blue-while-test-rule-serves-green."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-deployment-holds-production-on-blue-while-test-rule-serves-green"
GROUP = "blue-green"
SERVICES = ["ecs", "elbv2"]

# AWS-published Amazon Linux 2023 image index, pinned by digest; no task is ever started.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DEPLOYMENT_TIMEOUT_S = 900
_ELB_ACTIONS = {
    "Read": [
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
    ],
    "Write": [
        "elasticloadbalancing:RegisterTargets",
        "elasticloadbalancing:DeregisterTargets",
        "elasticloadbalancing:ModifyListener",
        "elasticloadbalancing:ModifyRule",
    ],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120))


def _infra_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-elbrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": _ELB_ACTIONS["Read"], "Resource": "*"},
            {"Effect": "Allow", "Action": _ELB_ACTIONS["Write"],
             "Resource": f"arn:{arn.split(':')[1]}:elasticloadbalancing:{ctx.region}:{ctx.account}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="elb-traffic-shift",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="elb-traffic-shift"),
        "NoSuchEntity"))
    return arn


def _delete_group_when_free(ec2, group_id: str, budget_s: float) -> None:
    """Delete the group once the load balancer's interfaces have left it."""
    _poll(lambda: ec2.describe_network_interfaces(
              Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"],
          lambda enis: not enis, "load balancer interfaces released", budget_s)
    ec2.delete_security_group(GroupId=group_id)


def _delete_load_balancer(elbv2, arn: str, budget_s: float) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)

    def gone() -> bool:
        try:
            elbv2.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _poll(gone, bool, "load balancer deleted", budget_s)


def _delete_service(ecs, cluster: str, service: str, budget_s: float) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda svcs: all(s["status"] == "INACTIVE" for s in svcs),
          "service INACTIVE", budget_s)


def _weights(elbv2, rule_arn: str) -> dict:
    """Target group ARN to weight, for the forward action of one listener rule."""
    rule = elbv2.describe_rules(RuleArns=[rule_arn])["Rules"][0]
    forward = [a for a in rule["Actions"] if a["Type"] == "forward"]
    assert len(forward) == 1, f"rule actions are {rule['Actions']!r}, expected one forward"
    groups = forward[0].get("ForwardConfig", {}).get("TargetGroups")
    if groups is None:
        return {forward[0]["TargetGroupArn"]: 1}
    return {g["TargetGroupArn"]: g.get("Weight", 1) for g in groups}


def _named(weights: dict, groups: dict) -> dict:
    """Weights keyed by the check's own label for each target group."""
    label = {arn: name for name, arn in groups.items()}
    return {label.get(arn, "other"): w for arn, w in weights.items()}


def _deployments(ecs, cluster: str, service: str) -> list:
    out, token = [], None
    while True:
        kw = {"cluster": cluster, "service": service}
        if token:
            kw["nextToken"] = token
        page = ecs.list_service_deployments(**kw)
        out.extend(page["serviceDeployments"])
        token = page.get("nextToken")
        if not token:
            return out


def _describe_deployment(ecs, arn: str) -> dict:
    got = ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"]
    assert len(got) == 1, f"describing one deployment returned {len(got)}"
    return got[0]


def _register_revision(ctx, ecs, family: str, marker: str) -> str:
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="256", memory="512",
        containerDefinitions=[{
            "name": "web", "image": _IMAGE, "essential": True,
            "command": ["sleep", "3600"],
            "portMappings": [{"containerPort": 80, "protocol": "tcp"}],
            "environment": [{"name": "REVISION", "value": marker}],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def drop(a=arn) -> None:
        ecs.deregister_task_definition(taskDefinition=a)
        ecs.delete_task_definitions(taskDefinitions=[a])

    ctx.on_cleanup(drop)
    return arn


def _canary(hooks: list) -> dict:
    return {
        "strategy": "CANARY",
        "maximumPercent": 200,
        "minimumHealthyPercent": 100,
        "bakeTimeInMinutes": 0,
        "canaryConfiguration": {"canaryPercent": 10.0, "canaryBakeTimeInMinutes": 0},
        "lifecycleHooks": hooks,
    }


def _create_service(ecs, kwargs: dict, budget_s: float) -> None:
    """CreateService, retrying only while the new role is not yet assumable by ECS."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            ecs.create_service(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "role" not in err["Message"].lower():
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateService kept refusing the new role")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paused after its test traffic shift, a canary deployment has the test rule wholly on the
    target group its new revision fills while production stays on the serving group;
    continuing it moves production to the new group.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/canary-deployment.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb-resources-for-blue-green.html
    """
    ec2, elbv2 = ctx.client("ec2"), ctx.client("elbv2")
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the network offers {len(net.subnet_ids)} subnet(s), need 2"
    base = ctx.unique_name("sim2real-xsvc-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group_id = ec2.create_security_group(
        GroupName=base, Description="sim2real-xsvc load balancer, no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_group_when_free(ec2, group_id, _budget(ctx, 300)),
                             "InvalidGroup.NotFound"))
    role_arn = _infra_role(ctx, iam)

    lb_arn = elbv2.create_load_balancer(
        Name=base, Subnets=subnets, SecurityGroups=[group_id], Scheme="internal",
        Type="application", IpAddressType="ipv4", Tags=tag,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_load_balancer(elbv2, lb_arn, _budget(ctx, 300)),
                             "LoadBalancerNotFound"))

    groups = {}
    for color in ("primary", "alternate"):
        arn = elbv2.create_target_group(
            Name=f"{base}-{color[0]}", Protocol="HTTP", Port=80, VpcId=net.vpc_id,
            TargetType="ip", HealthCheckPath="/", Tags=tag,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elbv2.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        groups[color] = arn
    primary, alternate = groups["primary"], groups["alternate"]

    rules = {}
    for purpose, port in (("production", 80), ("test", 8080)):
        listener = elbv2.create_listener(
            LoadBalancerArn=lb_arn, Protocol="HTTP", Port=port,
            DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
                "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "none"}}],
            Tags=tag,
        )["Listeners"][0]["ListenerArn"]
        ctx.on_cleanup(_teardown(lambda a=listener: elbv2.delete_listener(ListenerArn=a),
                                 "ListenerNotFound"))
        rule = elbv2.create_rule(
            ListenerArn=listener, Priority=10,
            Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
            Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
                {"TargetGroupArn": primary, "Weight": 1}, {"TargetGroupArn": alternate, "Weight": 0}]}}],
            Tags=tag,
        )["Rules"][0]["RuleArn"]
        ctx.on_cleanup(_teardown(lambda a=rule: elbv2.delete_rule(RuleArn=a), "RuleNotFound"))
        rules[purpose] = rule

    cluster = ecs.create_cluster(clusterName=base, tags=[{"key": "sim2real", "value": CHECK}])
    cluster_arn = cluster["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn),
                             "ClusterNotFoundException"))
    first_rev = _register_revision(ctx, ecs, base, "one")
    second_rev = _register_revision(ctx, ecs, base, "two")

    _create_service(ecs, {
        "cluster": cluster_arn, "serviceName": base, "taskDefinition": first_rev,
        "desiredCount": 0, "launchType": "FARGATE",
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [group_id], "assignPublicIp": "DISABLED"}},
        "loadBalancers": [{
            "targetGroupArn": primary, "containerName": "web", "containerPort": 80,
            "advancedConfiguration": {
                "alternateTargetGroupArn": alternate, "productionListenerRule": rules["production"],
                "testListenerRule": rules["test"], "roleArn": role_arn},
        }],
        "deploymentController": {"type": "ECS"},
        "deploymentConfiguration": _canary([]),
        "tags": [{"key": "sim2real", "value": CHECK}],
    }, _budget(ctx, 120))
    ctx.on_cleanup(_teardown(
        lambda: _delete_service(ecs, cluster_arn, base, _budget(ctx, 600)),
        "ServiceNotFoundException"))

    initial = _poll(lambda: _deployments(ecs, cluster_arn, base),
                    lambda ds: len(ds) == 1 and ds[0]["status"] == "SUCCESSFUL",
                    "the service's first deployment SUCCESSFUL", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
    first_arn = initial[0]["serviceDeploymentArn"]

    # Production sits wholly on one group once a deployment finishes; the next one fills the other.
    settled = _weights(elbv2, rules["production"])
    live = [g for g in (primary, alternate) if settled.get(g, 0) > 0]
    assert len(live) == 1, f"after the first deployment production weights are {_named(settled, groups)!r}"
    live = live[0]
    idle = alternate if live == primary else primary

    ecs.update_service(
        cluster=cluster_arn, service=base, taskDefinition=second_rev,
        deploymentConfiguration=_canary([{
            "targetType": "PAUSE", "lifecycleStages": ["POST_TEST_TRAFFIC_SHIFT"],
            "timeoutConfiguration": {"timeoutInMinutes": 60, "action": "ROLLBACK"},
        }]),
    )
    listed = _poll(lambda: [d for d in _deployments(ecs, cluster_arn, base)
                            if d["serviceDeploymentArn"] != first_arn],
                   lambda ds: len(ds) == 1, "the update's deployment listed", _budget(ctx, 120))
    second_arn = listed[0]["serviceDeploymentArn"]

    paused = _poll(lambda: _describe_deployment(ecs, second_arn),
                   lambda d: any(h.get("status") == "AWAITING_ACTION"
                                 for h in d.get("lifecycleHookDetails", []))
                   or d["status"] not in ("PENDING", "IN_PROGRESS"),
                   "the pause hook awaiting action", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
    assert paused["status"] == "IN_PROGRESS", (
        f"deployment ended {paused['status']!r} ({paused.get('statusReason')!r}) before its pause hook"
    )
    assert paused["lifecycleStage"] == "POST_TEST_TRAFFIC_SHIFT", (
        f"paused at stage {paused['lifecycleStage']!r}, expected POST_TEST_TRAFFIC_SHIFT"
    )
    hooks = [h for h in paused["lifecycleHookDetails"] if h.get("status") == "AWAITING_ACTION"]
    assert len(hooks) == 1 and hooks[0]["targetType"] == "PAUSE", f"hooks: {hooks!r}"

    test_w = _weights(elbv2, rules["test"])
    prod_w = _weights(elbv2, rules["production"])
    assert test_w.get(idle, 0) > 0 and test_w.get(live, 0) == 0, (
        f"test rule weights while paused are {_named(test_w, groups)!r}; expected all test "
        "traffic on the group the new revision fills"
    )
    assert prod_w.get(live, 0) > 0 and prod_w.get(idle, 0) == 0, (
        f"production rule weights while paused are {_named(prod_w, groups)!r}; expected all "
        "production traffic still on the group the previous revision serves"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=second_arn,
                                    hookId=hooks[0]["hookId"], action="CONTINUE")
    final = _poll(lambda: _describe_deployment(ecs, second_arn),
                  lambda d: d["status"] not in ("PENDING", "IN_PROGRESS"),
                  "the continued deployment finished", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
    assert final["status"] == "SUCCESSFUL", (
        f"continued deployment ended {final['status']!r}: {final.get('statusReason')!r}"
    )
    prod_after = _weights(elbv2, rules["production"])
    assert prod_after.get(idle, 0) > 0 and prod_after.get(live, 0) == 0, (
        f"production rule weights after the deployment are {_named(prod_after, groups)!r}; "
        "expected all production traffic on the group the new revision fills"
    )
    svc = ecs.describe_services(cluster=cluster_arn, services=[base])["services"][0]
    assert svc["taskDefinition"] == second_rev, (
        f"service runs {svc['taskDefinition'].rsplit(':', 1)[-1]!r}, expected the second revision"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
