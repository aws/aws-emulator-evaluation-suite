"""linear-service-without-load-balancer-advanced-configuration-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "linear-service-without-load-balancer-advanced-configuration-rejected"
GROUP = "deployment-strategy"
SERVICES = ["ecs", "elbv2", "iam"]

# AWS-published base image, pinned by its index digest; the service never places a task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "2e4204014461fc46abcd28b6d2bf6e90ede7b4bd43b83d4a43b5bf8a55abc2b2"
)
_LB_POLICY = "AmazonECSInfrastructureRolePolicyForLoadBalancers"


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


def _until(ctx, read, done, what: str, cap: float = 300.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` once the wait is spent."""
    left = ctx.time_left()
    stop = time.monotonic() + (cap if left is None else max(15.0, min(cap, left - 20.0)))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"waited for {what}; last read {value!r}")
        time.sleep(2)


def _create_service(ecs, request: dict) -> dict:
    """CreateService, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return ecs.create_service(**request)["service"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or "assume" in err.get("Message", "").lower()
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    raise AssertionError("CreateService was never attempted")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _drop_service(ctx, ecs, cluster: str, name: str) -> None:
    """Force-delete the service and wait until it reads INACTIVE."""
    _teardown(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
              "ServiceNotFoundException")()
    _until(ctx, lambda: ecs.describe_services(cluster=cluster, services=[name])["services"],
           lambda s: not s or s[0]["status"] == "INACTIVE", "the service to read INACTIVE", 240.0)


def _drop_load_balancer(ctx, elb, arn: str) -> None:
    """Delete the load balancer and wait until it no longer describes."""
    _teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")()

    def gone() -> bool:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _until(ctx, gone, bool, "the load balancer to be deleted", 240.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      f"depends:aws-managed-policy:{_LB_POLICY}")
def run(ctx) -> None:
    """CreateService refuses a LINEAR service whose load balancer names no advancedConfiguration,
    creating nothing; the identical request carrying the alternate group, rule and role succeeds.
    """
    ecs = ctx.client("ecs")
    elb = ctx.client("elbv2")
    iam = ctx.client("iam")
    net = ctx.network()
    base = ctx.unique_name("sim2real-linear-")
    state = {"service": False}

    role = f"{base}-elb"
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    policy_arn = f"arn:{role_arn.split(':')[1]}:iam::aws:policy/{_LB_POLICY}"

    def _drop_role() -> None:
        if state["service"]:
            raise AssertionError("role kept: the service using it was not confirmed deleted")
        _teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)

    groups = {}
    for colour in ("blue", "green"):
        tg = elb.create_target_group(
            Name=f"{base[-24:]}-{colour[0]}", Protocol="HTTP", Port=80, VpcId=net.vpc_id,
            TargetType="ip", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=tg: elb.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        groups[colour] = tg

    lb = elb.create_load_balancer(
        Name=base[-32:], Subnets=list(net.subnet_ids[:2]), SecurityGroups=[net.security_group_id],
        Scheme="internal", Type="application", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_load_balancer(ctx, elb, lb))

    listener = elb.create_listener(
        LoadBalancerArn=lb, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    rule = elb.create_rule(
        ListenerArn=listener, Priority=10,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
        Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
            {"TargetGroupArn": groups["blue"], "Weight": 1},
            {"TargetGroupArn": groups["green"], "Weight": 0}]}}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_rule(RuleArn=rule), "RuleNotFound"))

    tag = [{"key": "sim2real", "value": CHECK}]
    ecs.create_cluster(clusterName=base, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=base), "ClusterNotFoundException"))
    td = ecs.register_task_definition(
        family=base, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256",
        memory="512", tags=tag,
        containerDefinitions=[{"name": "web", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "300"],
                               "portMappings": [{"containerPort": 80, "protocol": "tcp"}]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_revision() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=td), "ClientException")()
        ecs.delete_task_definitions(taskDefinitions=[td])

    ctx.on_cleanup(_drop_revision)

    net_conf = {"awsvpcConfiguration": {
        "subnets": list(net.subnet_ids[:2]), "securityGroups": [net.security_group_id]}}
    name = f"{base}-svc"

    def request(**binding) -> dict:
        return dict(
            cluster=base, serviceName=name, taskDefinition=td, desiredCount=0,
            launchType="FARGATE", deploymentController={"type": "ECS"},
            deploymentConfiguration={"strategy": "LINEAR", "linearConfiguration": {
                "stepPercent": 50.0, "stepBakeTimeInMinutes": 0}},
            loadBalancers=[{"targetGroupArn": groups["blue"], "containerName": "web",
                            "containerPort": 80, **binding}],
            networkConfiguration=net_conf, tags=tag,
        )

    def _release() -> None:
        _drop_service(ctx, ecs, base, name)
        state["service"] = False

    # Registered before the refused call, so a create that is wrongly accepted is still removed.
    state["service"] = True
    ctx.on_cleanup(_release)
    got = _refusal(lambda: ecs.create_service(**request()))
    assert got == ("ClientException", "advancedConfiguration field is required for all "
                   "loadBalancers when using the linear deployment strategy"), (
        f"a LINEAR service whose load balancer has no advancedConfiguration was refused with {got!r}"
    )
    after = ecs.describe_services(cluster=base, services=[name])
    assert (after["services"], [f["reason"] for f in after["failures"]]) == ([], ["MISSING"]), (
        f"the refused service reads {after['services']!r}, failures {after['failures']!r}"
    )

    advanced = {"alternateTargetGroupArn": groups["green"], "productionListenerRule": rule,
                "roleArn": role_arn}
    made = _create_service(ecs, request(advancedConfiguration=advanced))
    assert made["serviceName"] == name, f"the control create answered for {made['serviceName']!r}"
    read = ecs.describe_services(cluster=base, services=[name])["services"]
    assert [(s["status"], s["loadBalancers"][0].get("advancedConfiguration")) for s in read] == [
        ("ACTIVE", advanced)
    ], f"the control service reads {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
