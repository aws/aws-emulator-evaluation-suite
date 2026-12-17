"""delete-blue-green-service-leaves-load-balancer-rule-and-target-groups."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-blue-green-service-leaves-load-balancer-rule-and-target-groups"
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


def _blue_green() -> dict:
    return {"strategy": "BLUE_GREEN", "maximumPercent": 200, "minimumHealthyPercent": 100,
            "bakeTimeInMinutes": 0}


def _snapshot(elbv2, estate: dict) -> dict:
    """What the load balancer side holds: its state, its rule and both target groups."""
    lb = elbv2.describe_load_balancers(LoadBalancerArns=[estate["lb_arn"]])["LoadBalancers"][0]
    rule = elbv2.describe_rules(RuleArns=[estate["rules"]["production"]])["Rules"][0]
    groups = elbv2.describe_target_groups(
        TargetGroupArns=list(estate["groups"].values()))["TargetGroups"]
    return {
        "lb_state": lb["State"]["Code"],
        "rule": (rule["Priority"], rule["Conditions"], rule["Actions"]),
        "groups": sorted((g["TargetGroupArn"], tuple(g["LoadBalancerArns"])) for g in groups),
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a blue/green service leaves its load balancer, its production rule as ECS last
    set it and both target groups in place, and a new service can attach to them again.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeleteService.html
    """
    ecs, elbv2 = ctx.client("ecs"), ctx.client("elbv2")
    estate = _estate(ctx, test_listener=False)
    cluster_arn, base, groups = estate["cluster_arn"], estate["base"], estate["groups"]
    advanced = {"alternateTargetGroupArn": groups["alternate"],
                "productionListenerRule": estate["rules"]["production"],
                "roleArn": estate["role_arn"]}
    request = _service_request(estate, _blue_green(), advanced=advanced)

    _create_service(ecs, request, _budget(ctx, 120))
    ctx.on_cleanup(_teardown(
        lambda: _delete_service(ecs, cluster_arn, base, _budget(ctx, 600)),
        "ServiceNotFoundException"))
    _poll(lambda: _deployments(ecs, cluster_arn, base),
          lambda ds: len(ds) == 1 and ds[0]["status"] == "SUCCESSFUL",
          "the service's first deployment SUCCESSFUL", _budget(ctx, _DEPLOYMENT_TIMEOUT_S))
    _poll(lambda: elbv2.describe_load_balancers(
              LoadBalancerArns=[estate["lb_arn"]])["LoadBalancers"][0]["State"]["Code"],
          lambda code: code != "provisioning", "load balancer provisioned", _budget(ctx, 600))
    before = _snapshot(elbv2, estate)
    live = [g for g in groups.values() if _weights(elbv2, estate["rules"]["production"]).get(g, 0)]
    assert len(live) == 1, f"production weights before the delete: {before['rule'][2]!r}"
    assert before["groups"] == sorted((g, (estate["lb_arn"],)) for g in groups.values()), (
        f"both target groups should sit behind the load balancer, got {len(before['groups'])} rows"
    )

    _delete_service(ecs, cluster_arn, base, _budget(ctx, 600))
    gone = ecs.describe_services(cluster=cluster_arn, services=[base])["services"]
    assert [s["status"] for s in gone] == ["INACTIVE"], f"deleted service reads {gone!r}"

    after = _snapshot(elbv2, estate)
    assert after["lb_state"] == before["lb_state"] == "active", (
        f"load balancer state went {before['lb_state']!r} -> {after['lb_state']!r}"
    )
    assert after["rule"] == before["rule"], (
        f"production rule changed with the service delete: {before['rule']!r} -> {after['rule']!r}"
    )
    assert after["groups"] == before["groups"], (
        f"target groups changed with the service delete: {before['groups']!r} -> {after['groups']!r}"
    )

    # The untouched groups and rule still serve a new service.
    again = f"{base}-2"
    _create_service(ecs, {**request, "serviceName": again}, _budget(ctx, 120))
    ctx.on_cleanup(_teardown(
        lambda: _delete_service(ecs, cluster_arn, again, _budget(ctx, 600)),
        "ServiceNotFoundException"))
    fresh = ecs.describe_services(cluster=cluster_arn, services=[again])["services"][0]
    assert fresh["status"] == "ACTIVE", f"second service status {fresh['status']!r}"
    assert fresh["loadBalancers"][0]["targetGroupArn"] == groups["primary"], (
        "second service attached a different target group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
