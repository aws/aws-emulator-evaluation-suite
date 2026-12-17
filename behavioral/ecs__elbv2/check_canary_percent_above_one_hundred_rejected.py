"""canary-percent-above-one-hundred-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-percent-above-one-hundred-rejected"
GROUP = "native-blue-green"
SERVICES = ["ecs", "elbv2"]

# An AWS-published base image pinned by digest; the services keep zero tasks.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_TAG = {"Key": "sim2real", "Value": "ecs-canary-percent-bound"}

# The Elastic Load Balancing actions ECS documents for its load balancer infrastructure role.
_ELB_ACTIONS = [
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:DescribeTargetGroups",
    "elasticloadbalancing:DescribeTargetHealth",
    "elasticloadbalancing:RegisterTargets",
    "elasticloadbalancing:DeregisterTargets",
    "elasticloadbalancing:ModifyListener",
    "elasticloadbalancing:ModifyRule",
]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(fn, attempts: int = 10) -> None:
    """Delete once the holder (an ENI or a rule being released) lets go; bounded with backoff."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "TargetGroupNotFound":
                return
            if code not in ("DependencyViolation", "ResourceInUse") or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 40.0)


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _elb_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-ecslb-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="elb-traffic-shift", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ELB_ACTIONS, "Resource": "*"}]}))
    return arn


def _error(fn) -> tuple[str, str]:
    """The (code, message) of a refused call; an accepted call is itself the failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {str(result)[:200]}")


def _private_network(ctx, ec2):
    """A VPC with two subnets in distinct zones and one security group; nothing reaches it."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.86.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"an ALB needs two zones; the region offers {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.86.{index}.0/24", AvailabilityZone=zone,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real closed group",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=sg)))
    return vpc, subnets, sg


def _delete_load_balancer(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_service(ecs, cluster: str, service: str) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    end = time.monotonic() + 300
    while ecs.describe_services(cluster=cluster, services=[service])["services"][0]["status"] \
            != "INACTIVE":
        if time.monotonic() > end:
            raise AssertionError(f"service {service} not INACTIVE after 300 s")
        time.sleep(2)


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A CANARY deployment's canaryPercent is bounded at 100.0: 100.1 is refused and no service
    exists, while the same service at exactly 100.0 is created with that percent."""
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    vpc, subnets, sg = _private_network(ctx, ec2)
    role_arn = _elb_role(ctx, iam)
    groups = []
    for prefix in ("sim2real-xsvc-p-", "sim2real-xsvc-a-"):
        arn = elbv2.create_target_group(
            Name=ctx.unique_name(prefix)[:32], Protocol="HTTP", Port=8000, VpcId=vpc,
            TargetType="ip", Tags=[_TAG])["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(lambda a=arn: _retry_dependency(
            lambda: elbv2.delete_target_group(TargetGroupArn=a)))
        groups.append(arn)
    primary, alternate = groups
    lb_arn = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-alb-")[:32], Subnets=subnets, SecurityGroups=[sg],
        Scheme="internal", Type="application", Tags=[_TAG])["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_load_balancer(elbv2, lb_arn), "LoadBalancerNotFound"))
    listener = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80, Tags=[_TAG],
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "no rule"}}],
    )["Listeners"][0]["ListenerArn"]
    rule = elbv2.create_rule(
        ListenerArn=listener, Priority=7, Tags=[_TAG],
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
        Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
            {"TargetGroupArn": primary, "Weight": 1},
            {"TargetGroupArn": alternate, "Weight": 0}]}}])["Rules"][0]["RuleArn"]

    cluster = ctx.unique_name("sim2real-xsvc-cl-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": _TAG["Value"]}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-td-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        tags=[{"key": "sim2real", "value": _TAG["Value"]}],
        containerDefinitions=[{"name": "web", "image": _IMAGE, "essential": True,
                               "portMappings": [{"containerPort": 8000, "protocol": "tcp"}]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, td))
    service = ctx.unique_name("sim2real-xsvc-svc-")

    def create(percent: float) -> dict:
        made = ecs.create_service(
            cluster=cluster, serviceName=service, taskDefinition=td, desiredCount=0,
            launchType="FARGATE", deploymentController={"type": "ECS"},
            deploymentConfiguration={
                "strategy": "CANARY", "bakeTimeInMinutes": 0,
                "canaryConfiguration": {"canaryPercent": percent, "canaryBakeTimeInMinutes": 0}},
            loadBalancers=[{
                "targetGroupArn": primary, "containerName": "web", "containerPort": 8000,
                "advancedConfiguration": {"alternateTargetGroupArn": alternate,
                                          "productionListenerRule": rule, "roleArn": role_arn}}],
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": subnets, "securityGroups": [sg], "assignPublicIp": "DISABLED"}},
            tags=[{"key": "sim2real", "value": _TAG["Value"]}])["service"]
        ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))
        return made

    refused = _error(lambda: create(100.1))
    assert refused == (
        "InvalidParameterException", "Canary percent must be between 0.1 and 100.0 inclusive"
    ), (
        f"a canaryPercent of 100.1 answered {refused!r}")
    missing = ecs.describe_services(cluster=cluster, services=[service])
    assert [f["reason"] for f in missing["failures"]] == ["MISSING"] and not missing["services"], (
        f"the refused service must not exist; DescribeServices returned "
        f"{len(missing['services'])} service(s) and failures {missing['failures']!r}")

    created = None
    for attempt in range(10):
        try:
            created = create(100.0)
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by ECS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    read = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    config = read["deploymentConfiguration"]
    assert created["status"] == "ACTIVE" and config["strategy"] == "CANARY" and \
        config["canaryConfiguration"]["canaryPercent"] == 100.0, (
            f"the service at the bound was created {created['status']!r} with strategy "
            f"{config.get('strategy')!r} and canary {config.get('canaryConfiguration')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
