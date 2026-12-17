"""create-linear-service-alternate-target-group-same-as-primary-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-linear-service-alternate-target-group-same-as-primary-rejected"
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


def _linear() -> dict:
    return {"strategy": "LINEAR", "maximumPercent": 200, "minimumHealthyPercent": 100,
            "bakeTimeInMinutes": 0,
            "linearConfiguration": {"stepPercent": 50.0, "stepBakeTimeInMinutes": 0}}


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _service_names(ecs, cluster: str) -> set:
    names, token = set(), None
    while True:
        page = ecs.list_services(cluster=cluster, **({"nextToken": token} if token else {}))
        names.update(a.rsplit("/", 1)[-1] for a in page["serviceArns"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses a linear deployment whose alternate target group is its primary
    target group, and creates nothing; with a distinct alternate group it succeeds.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb-resources-for-blue-green.html
    """
    ecs = ctx.client("ecs")
    estate = _estate(ctx, test_listener=False)
    cluster_arn, base, groups = estate["cluster_arn"], estate["base"], estate["groups"]
    advanced = {"alternateTargetGroupArn": groups["primary"],
                "productionListenerRule": estate["rules"]["production"],
                "roleArn": estate["role_arn"]}

    # Registered first: a target that accepts the refused request still has its service removed.
    ctx.on_cleanup(_teardown(
        lambda: _delete_service(ecs, cluster_arn, base, _budget(ctx, 600)),
        "ServiceNotFoundException"))
    got = _error(lambda: ecs.create_service(**_service_request(estate, _linear(),
                                                               advanced=advanced)))
    # The message ends with the refused target group's ARN; only its fixed text is exact.
    code, message = got
    text, _, named = message.rpartition(" ")
    assert (code, text) == ("ClientException", "Duplicate alternateTargetGroupArn found:"), (
        f"refusal was {code!r} with message {message!r}"
    )
    assert named.startswith("arn:") and ":targetgroup/" in named, (
        f"the message does not end with a target group ARN: {message!r}"
    )
    assert base not in _service_names(ecs, cluster_arn), "the refused service was created"
    missing = ecs.describe_services(cluster=cluster_arn, services=[base])
    assert [f["reason"] for f in missing["failures"]] == ["MISSING"], (
        f"describe after the refusal: {missing!r}"
    )

    _create_service(ecs, _service_request(estate, _linear(),
                                          advanced={**advanced, "alternateTargetGroupArn": groups["alternate"]}),
                    _budget(ctx, 120))
    svc = ecs.describe_services(cluster=cluster_arn, services=[base])["services"][0]
    assert svc["status"] == "ACTIVE", f"the control service is {svc['status']!r}"
    echoed = svc["loadBalancers"][0]["advancedConfiguration"]["alternateTargetGroupArn"]
    assert echoed == groups["alternate"], "the control service does not read back its alternate group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
