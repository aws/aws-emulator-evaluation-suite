"""service-with-six-target-groups-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-with-six-target-groups-rejected"
GROUP = "load-balancing"
SERVICES = ["ecs", "elbv2"]

# AWS-published base image pinned by digest; the services here never start a task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_CONTAINER = "app"
_PORT = 8000
_LIMIT = 5
_EXPECTED_MESSAGE = (
    f"Maximum {_LIMIT} load balancer configurations allowed per ECS service.  "
    f"Currently {_LIMIT + 1} load balancer configurations in request."
)
_DRAIN_WAIT_S = 300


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _quiet(undo, *not_found: str):
    """A cleanup that runs undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remove_group(ec2, group_id: str) -> None:
    """Delete a security group, backing off while a released interface still holds it."""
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


def _drop_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise

    def inactive():
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        return not found or found[0]["status"] == "INACTIVE"

    _poll(inactive, f"service {service} to become inactive", _DRAIN_WAIT_S)


def _drop_balancer(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)

    def absent():
        try:
            elbv2.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _poll(absent, "the load balancer to be deleted", _DRAIN_WAIT_S)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A service is refused six load balancer target groups, one past the fixed limit of five,
    and is not created; the same service with five of those groups is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/register-multiple-targetgroups.html
    """
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnets; two zones are needed"

    stem = ctx.unique_name("sim2real-xsvc-")
    ec2_tags = [{"Key": "sim2real", "Value": CHECK}]
    ecs_tags = [{"key": "sim2real", "value": CHECK}]

    sg = ec2.create_security_group(
        GroupName=stem, Description="sim2real group with no inbound rule", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": ec2_tags}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _remove_group(ec2, g))

    balancer = elbv2.create_load_balancer(
        Name=stem, Subnets=subnets, SecurityGroups=[sg], Scheme="internal", Type="application",
        Tags=ec2_tags,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=balancer: _drop_balancer(elbv2, a))

    target_groups = []
    for i in range(_LIMIT + 1):
        arn = elbv2.create_target_group(
            Name=f"{stem}-t{i}", Protocol="HTTP", Port=_PORT, VpcId=net.vpc_id, TargetType="ip",
            Tags=ec2_tags,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_quiet(lambda a=arn: elbv2.delete_target_group(TargetGroupArn=a),
                              "TargetGroupNotFound"))
        target_groups.append(arn)

    # Each group needs the load balancer: the first through the default action, the rest by path.
    listener = elbv2.create_listener(
        LoadBalancerArn=balancer, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": target_groups[0]}], Tags=ec2_tags,
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_quiet(lambda a=listener: elbv2.delete_listener(ListenerArn=a), "ListenerNotFound"))
    for priority, arn in enumerate(target_groups[1:], start=1):
        rule = elbv2.create_rule(
            ListenerArn=listener, Priority=priority,
            Conditions=[{"Field": "path-pattern", "Values": [f"/route{priority}/*"]}],
            Actions=[{"Type": "forward", "TargetGroupArn": arn}], Tags=ec2_tags,
        )["Rules"][0]["RuleArn"]
        ctx.on_cleanup(_quiet(lambda a=rule: elbv2.delete_rule(RuleArn=a), "RuleNotFound"))

    cluster = ecs.create_cluster(clusterName=stem, tags=ecs_tags)["cluster"]["clusterArn"]
    ctx.on_cleanup(_quiet(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    family = ecs.register_task_definition(
        family=stem, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=ecs_tags,
        containerDefinitions=[{
            "name": _CONTAINER, "image": _IMAGE, "essential": True,
            "portMappings": [{"containerPort": _PORT, "protocol": "tcp"}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire_family(arn=family):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire_family)

    service = f"{stem}-svc"
    network = {"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [sg],
                                       "assignPublicIp": "DISABLED"}}

    def create(groups):
        return ecs.create_service(
            cluster=cluster, serviceName=service, taskDefinition=family, desiredCount=0,
            launchType="FARGATE", networkConfiguration=network, tags=ecs_tags,
            loadBalancers=[{"targetGroupArn": g, "containerName": _CONTAINER,
                            "containerPort": _PORT} for g in groups],
        )

    # Registered before the refused call, so a target that wrongly accepts it is still cleaned up.
    ctx.on_cleanup(lambda c=cluster, s=service: _drop_service(ecs, c, s))

    code, message = _refusal(lambda: create(target_groups))
    assert code == "ClientException", (
        f"six target groups were refused with {code!r}, expected 'ClientException'"
    )
    assert message == _EXPECTED_MESSAGE, (
        f"six target groups were refused with message {message!r}, expected {_EXPECTED_MESSAGE!r}"
    )

    absent = ecs.describe_services(cluster=cluster, services=[service])
    assert absent["services"] == [], (
        f"the refused service exists: {[s['status'] for s in absent['services']]!r}"
    )
    reasons = [f["reason"] for f in absent["failures"]]
    assert reasons == ["MISSING"], f"describing the refused service gave failures {reasons!r}"

    create(target_groups[:_LIMIT])
    held = ecs.describe_services(cluster=cluster, services=[service])["services"]
    assert [s["status"] for s in held] == ["ACTIVE"], (
        f"the five-group service reads back as {[s['status'] for s in held]!r}, expected ACTIVE"
    )
    bound = sorted(b["targetGroupArn"] for b in held[0]["loadBalancers"])
    assert bound == sorted(target_groups[:_LIMIT]), (
        f"the five-group service holds {len(bound)} bindings, expected the {_LIMIT} it was given"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
