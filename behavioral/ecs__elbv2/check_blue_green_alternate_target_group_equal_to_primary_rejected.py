"""blue-green-alternate-target-group-equal-to-primary-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-alternate-target-group-equal-to-primary-rejected"
GROUP = "blue-green-traffic"
SERVICES = ["ecs", "elbv2"]

# AWS-published Amazon Linux 2023 image list, pinned by digest; the service runs no task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PORT = 8080
_TAG = [{"Key": "sim2real", "Value": CHECK}]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(ctx, read, done, *, what: str, timeout_s: float = 300.0):
    """Read until ``done(value)``, bounded by the check's remaining time; raise on timeout."""
    left = ctx.time_left()
    budget = timeout_s if left is None else min(timeout_s, max(left - 20.0, 1.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, tg_arns: list[str], rule_arn: str) -> str:
    """The role ECS assumes to shift this check's listener rule between its two groups."""
    name = ctx.unique_name("sim2real-xsvc-bgneg-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]

    def _drop() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="shift"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "elasticloadbalancing:DescribeListeners",
                    "elasticloadbalancing:DescribeRules",
                    "elasticloadbalancing:DescribeTargetGroups",
                    "elasticloadbalancing:DescribeTargetHealth",
                ],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": ["elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets"],
                "Resource": tg_arns,
            },
            {"Effect": "Allow", "Action": "elasticloadbalancing:ModifyRule", "Resource": rule_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="shift", PolicyDocument=json.dumps(doc))
    return arn


def _service_status(ecs, cluster: str, name: str) -> str | None:
    """The service's status, or None when ECS reports it missing."""
    found = ecs.describe_services(cluster=cluster, services=[name])["services"]
    return found[0]["status"] if found else None


def _delete_service(ctx, ecs, cluster: str, name: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotFoundException":
            raise
    _poll(
        ctx, lambda: _service_status(ecs, cluster, name), lambda s: s in (None, "INACTIVE"),
        what="service INACTIVE", timeout_s=300,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A BLUE_GREEN service whose alternate target group is its primary one is refused and not
    created; the same request naming a distinct alternate group creates the service.
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"the network offers {len(net.subnet_ids)} subnets, need 2"

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-bgneg-"), Description="sim2real blue/green refusal",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    def _drop_sg() -> None:
        # The deleted load balancer's interfaces can hold the group for a short while.
        for attempt in range(10):
            try:
                ec2.delete_security_group(GroupId=sg)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(min(2 ** (attempt + 1), 30))

    ctx.on_cleanup(_drop_sg)

    lb = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-bgn-")[:32], Subnets=subnets, SecurityGroups=[sg],
        Scheme="internal", Type="application", Tags=_TAG,
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def _drop_lb() -> None:
        _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb), "LoadBalancerNotFound")()
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    ctx.on_cleanup(_drop_lb)

    tgs = []
    for label in ("p", "q"):
        tg = elbv2.create_target_group(
            Name=ctx.unique_name(f"sim2real-bgn{label}-")[:32], Protocol="HTTP", Port=_PORT,
            VpcId=net.vpc_id, TargetType="ip", Tags=_TAG,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda t=tg: elbv2.delete_target_group(TargetGroupArn=t), "TargetGroupNotFound"))
        tgs.append(tg)
    primary, alternate = tgs

    listener = elbv2.create_listener(
        LoadBalancerArn=lb, Protocol="HTTP", Port=_PORT,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}],
        Tags=_TAG,
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    rule = elbv2.create_rule(
        ListenerArn=listener, Priority=5,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
        Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
            {"TargetGroupArn": primary, "Weight": 100},
            {"TargetGroupArn": alternate, "Weight": 0},
        ]}}],
        Tags=_TAG,
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_rule(RuleArn=rule), "RuleNotFound"))

    role_arn = _role(ctx, iam, tgs, rule)

    cluster = ecs.create_cluster(
        clusterName=ctx.unique_name("sim2real-xsvc-bgneg-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterName"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-bgneg-td-"),
        containerDefinitions=[{
            "name": "web", "image": _IMAGE, "essential": True,
            "portMappings": [{"containerPort": _PORT, "protocol": "tcp"}],
        }],
        requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td)
        ecs.delete_task_definitions(taskDefinitions=[td])

    ctx.on_cleanup(_drop_td)

    name = ctx.unique_name("sim2real-bgn-svc-")

    def _create(alt: str):
        return ecs.create_service(
            cluster=cluster, serviceName=name, taskDefinition=td, desiredCount=0, launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [sg]}},
            loadBalancers=[{
                "targetGroupArn": primary, "containerName": "web", "containerPort": _PORT,
                "advancedConfiguration": {
                    "alternateTargetGroupArn": alt, "productionListenerRule": rule, "roleArn": role_arn,
                },
            }],
            deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0},
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    # Registered before the refused call, so an unexpected acceptance is still deleted.
    ctx.on_cleanup(lambda: _delete_service(ctx, ecs, cluster, name))
    code, msg = _refusal(lambda: _create(primary))
    # The message names the duplicated group; its ARN is read as a placeholder, not compared as text.
    got = (code, msg.replace(primary, "<target-group-arn>"))
    assert got == ("ClientException", "Duplicate alternateTargetGroupArn found: <target-group-arn>"), (
        f"naming the primary group as the alternate gave {got!r}"
    )
    assert _service_status(ecs, cluster, name) is None, (
        f"the refused service exists with status {_service_status(ecs, cluster, name)!r}"
    )

    # The role is new; its first use by ECS can race IAM propagation.
    for attempt in range(10):
        try:
            created = _create(alternate)["service"]
            break
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "InvalidParameterException" or "role" not in msg.lower() or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    lbs = created["loadBalancers"]
    assert [lb_cfg["advancedConfiguration"]["alternateTargetGroupArn"] for lb_cfg in lbs] == [alternate], (
        f"the created service carries {len(lbs)} load balancer entries, not the distinct alternate group"
    )
    assert _poll(
        ctx, lambda: _service_status(ecs, cluster, name), lambda s: s == "ACTIVE",
        what="the control service ACTIVE", timeout_s=120,
    ) == "ACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
