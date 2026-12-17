"""linear-deployment-steps-production-rule-onto-alternate-target-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "linear-deployment-steps-production-rule-onto-alternate-target-group"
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


def _estate(ctx, *, test_listener: bool) -> dict:
    """A security group, role, internal ALB, two IP target groups, rules, cluster and two revisions."""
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
    for label in ("primary", "alternate"):
        arn = elbv2.create_target_group(
            Name=f"{base}-{label[0]}", Protocol="HTTP", Port=80, VpcId=net.vpc_id,
            TargetType="ip", HealthCheckPath="/", Tags=tag,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elbv2.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        groups[label] = arn

    rules = {}
    ports = (("production", 80), ("test", 8080)) if test_listener else (("production", 80),)
    for purpose, port in ports:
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
                {"TargetGroupArn": groups["primary"], "Weight": 1},
                {"TargetGroupArn": groups["alternate"], "Weight": 0}]}}],
            Tags=tag,
        )["Rules"][0]["RuleArn"]
        ctx.on_cleanup(_teardown(lambda a=rule: elbv2.delete_rule(RuleArn=a), "RuleNotFound"))
        rules[purpose] = rule

    cluster_arn = ecs.create_cluster(
        clusterName=base, tags=[{"key": "sim2real", "value": CHECK}])["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn),
                             "ClusterNotFoundException"))
    revisions = [_register_revision(ctx, ecs, base, marker) for marker in ("one", "two")]
    return {"base": base, "subnets": subnets, "group_id": group_id, "role_arn": role_arn,
            "lb_arn": lb_arn, "groups": groups, "rules": rules, "cluster_arn": cluster_arn,
            "revisions": revisions}


def _service_request(estate: dict, deployment: dict, *, advanced: dict) -> dict:
    return {
        "cluster": estate["cluster_arn"], "serviceName": estate["base"],
        "taskDefinition": estate["revisions"][0], "desiredCount": 0, "launchType": "FARGATE",
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": estate["subnets"], "securityGroups": [estate["group_id"]],
            "assignPublicIp": "DISABLED"}},
        "loadBalancers": [{
            "targetGroupArn": estate["groups"]["primary"], "containerName": "web",
            "containerPort": 80, "advancedConfiguration": advanced,
        }],
        "deploymentController": {"type": "ECS"},
        "deploymentConfiguration": deployment,
        "tags": [{"key": "sim2real", "value": CHECK}],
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


def _linear(hooks: list) -> dict:
    return {
        "strategy": "LINEAR",
        "maximumPercent": 200,
        "minimumHealthyPercent": 100,
        "bakeTimeInMinutes": 0,
        "linearConfiguration": {"stepPercent": 50.0, "stepBakeTimeInMinutes": 0},
        "lifecycleHooks": hooks,
    }


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A linear deployment through advancedConfiguration shifts the production listener rule
    to the alternate target group in equal steps (shares 100/0, then 50/50), ending wholly on it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb-resources-for-blue-green.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_LinearConfiguration.html
    """
    ecs, elbv2 = ctx.client("ecs"), ctx.client("elbv2")
    estate = _estate(ctx, test_listener=False)
    cluster_arn, base, groups = estate["cluster_arn"], estate["base"], estate["groups"]
    prod_rule = estate["rules"]["production"]
    advanced = {"alternateTargetGroupArn": groups["alternate"],
                "productionListenerRule": prod_rule, "roleArn": estate["role_arn"]}

    _create_service(ecs, _service_request(estate, _linear([]), advanced=advanced),
                    _budget(ctx, 120))
    ctx.on_cleanup(_teardown(
        lambda: _delete_service(ecs, cluster_arn, base, _budget(ctx, 600)),
        "ServiceNotFoundException"))

    svc = ecs.describe_services(cluster=cluster_arn, services=[base])["services"][0]
    echoed = svc["loadBalancers"][0].get("advancedConfiguration")
    assert echoed == advanced, f"the service reads back advancedConfiguration {echoed!r}"
    assert svc["deploymentConfiguration"]["strategy"] == "LINEAR", (
        f"strategy reads back {svc['deploymentConfiguration'].get('strategy')!r}"
    )

    initial = _poll(lambda: _deployments(ecs, cluster_arn, base),
                    lambda ds: len(ds) == 1 and ds[0]["status"] == "SUCCESSFUL",
                    "the service's first deployment SUCCESSFUL", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
    first_arn = initial[0]["serviceDeploymentArn"]
    settled = _weights(elbv2, prod_rule)
    live = [g for g in groups.values() if settled.get(g, 0) > 0]
    assert len(live) == 1, f"after the first deployment production weights are {_named(settled, groups)!r}"
    live = live[0]
    idle = groups["alternate"] if live == groups["primary"] else groups["primary"]

    ecs.update_service(
        cluster=cluster_arn, service=base, taskDefinition=estate["revisions"][1],
        deploymentConfiguration=_linear([{
            "targetType": "PAUSE", "lifecycleStages": ["PRE_PRODUCTION_TRAFFIC_SHIFT"],
            "timeoutConfiguration": {"timeoutInMinutes": 60, "action": "ROLLBACK"},
        }]),
    )
    listed = _poll(lambda: [d for d in _deployments(ecs, cluster_arn, base)
                            if d["serviceDeploymentArn"] != first_arn],
                   lambda ds: len(ds) == 1, "the update's deployment listed", _budget(ctx, 120))
    arn = listed[0]["serviceDeploymentArn"]

    # A pause hook before every production step holds each step's weights for an exact read.
    steps, answered = [], set()
    for _ in range(3):
        held = _poll(lambda: _describe_deployment(ecs, arn),
                     lambda d: any(h.get("status") == "AWAITING_ACTION" and h["hookId"] not in answered
                                   for h in d.get("lifecycleHookDetails", []))
                     or d["status"] not in ("PENDING", "IN_PROGRESS"),
                     "a step's pause or the deployment's end", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
        if held["status"] not in ("PENDING", "IN_PROGRESS"):
            break
        hook = [h for h in held["lifecycleHookDetails"]
                if h.get("status") == "AWAITING_ACTION" and h["hookId"] not in answered][0]
        # A pre-shift hook is reported under the deployment's PRODUCTION_TRAFFIC_SHIFT stage.
        assert held["lifecycleStage"] == "PRODUCTION_TRAFFIC_SHIFT", (
            f"pause hook held at {held['lifecycleStage']!r}"
        )
        w = _weights(elbv2, prod_rule)
        total = sum(w.values())
        assert total > 0, f"production rule carries no weight: {_named(w, groups)!r}"
        # Weights are relative; the step is the share of the rule's total weight.
        steps.append((round(100 * w.get(live, 0) / total), round(100 * w.get(idle, 0) / total)))
        answered.add(hook["hookId"])
        ecs.continue_service_deployment(serviceDeploymentArn=arn, hookId=hook["hookId"],
                                        action="CONTINUE")

    assert steps == [(100, 0), (50, 50)], (
        f"production shares in % (serving group, new group) before each step were {steps!r}; "
        "expected [(100, 0), (50, 50)] for 50 % steps"
    )
    final = _poll(lambda: _describe_deployment(ecs, arn),
                  lambda d: d["status"] not in ("PENDING", "IN_PROGRESS"),
                  "the deployment finished", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
    assert final["status"] == "SUCCESSFUL", (
        f"deployment ended {final['status']!r}: {final.get('statusReason')!r}"
    )
    after = _weights(elbv2, prod_rule)
    assert after.get(idle, 0) > 0 and after.get(live, 0) == 0, (
        f"production rule weights after the deployment are {_named(after, groups)!r}; "
        "expected all production traffic on the group the new revision fills"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
