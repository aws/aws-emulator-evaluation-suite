"""listener-without-a-port-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listener-without-a-port-rejected"
GROUP = "load-balancing"
SERVICES = ["ecs", "elbv2"]

# AWS-published base image pinned by digest; the service here never starts a task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_NAME = "front"
_CONTAINER_PORT = 8080
_SETTLE_S = 300


def _until(read, what: str, budget_s: float):
    """Return read()'s first truthy answer, reading first and every 2 s; raise at the budget."""
    stop = time.monotonic() + budget_s
    while True:
        answer = read()
        if answer:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tolerant(undo, *not_found: str):
    """A cleanup that runs undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _delete_sg(ec2, group_id: str) -> None:
    """Delete a security group, backing off while a released interface still holds it."""
    wait = 2.0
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
        time.sleep(wait)
        wait = min(wait * 2, 30.0)


def _end_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise

    def inactive():
        rows = ecs.describe_services(cluster=cluster, services=[service])["services"]
        return not rows or rows[0]["status"] == "INACTIVE"

    _until(inactive, f"service {service} to become inactive", _SETTLE_S)


def _end_balancer(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)

    def gone():
        try:
            elbv2.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _until(gone, "the load balancer to be deleted", _SETTLE_S)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Application Load Balancer refuses an HTTP listener with no port and leaves its target
    group unattached; with port 80 the listener attaches it and a service binds to that group.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/create-listener.html
    """
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnets; two zones are needed"

    label = ctx.unique_name("sim2real-xsvc-")
    tags_ec2 = [{"Key": "sim2real", "Value": CHECK}]
    tags_ecs = [{"key": "sim2real", "value": CHECK}]

    sg = ec2.create_security_group(
        GroupName=label, Description="sim2real group with no inbound rule", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_ec2}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _delete_sg(ec2, g))

    lb = elbv2.create_load_balancer(
        Name=label, Subnets=subnets, SecurityGroups=[sg], Scheme="internal", Type="application",
        Tags=tags_ec2,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=lb: _end_balancer(elbv2, a))

    tg = elbv2.create_target_group(
        Name=label, Protocol="HTTP", Port=_CONTAINER_PORT, VpcId=net.vpc_id, TargetType="ip",
        Tags=tags_ec2,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_tolerant(lambda a=tg: elbv2.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))

    code, message = _refused(lambda: elbv2.create_listener(
        LoadBalancerArn=lb, Protocol="HTTP",
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}], Tags=tags_ec2,
    ))
    assert code == "ValidationError", f"a listener with no port was refused with {code!r}"
    assert message == "A listener port must be specified", (
        f"a listener with no port was refused with message {message!r}"
    )
    none_listed = [x["Port"] for page in
                   elbv2.get_paginator("describe_listeners").paginate(LoadBalancerArn=lb)
                   for x in page["Listeners"]]
    assert none_listed == [], f"the refused listener exists: ports {none_listed!r}"
    loose = elbv2.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0]
    assert loose["LoadBalancerArns"] == [], (
        f"the target group is attached to {len(loose['LoadBalancerArns'])} load balancer(s) "
        "though no listener forwards to it"
    )

    # The legal neighbour: the identical request with its port.
    made = elbv2.create_listener(
        LoadBalancerArn=lb, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}], Tags=tags_ec2,
    )["Listeners"][0]
    ctx.on_cleanup(_tolerant(lambda a=made["ListenerArn"]: elbv2.delete_listener(ListenerArn=a),
                             "ListenerNotFound"))

    listed = [x for page in elbv2.get_paginator("describe_listeners").paginate(LoadBalancerArn=lb)
              for x in page["Listeners"]]
    shapes = [(x["ListenerArn"] == made["ListenerArn"], x["Protocol"], x["Port"]) for x in listed]
    assert shapes == [(True, "HTTP", 80)], (
        f"the load balancer lists listeners as (own, protocol, port) {shapes!r}, "
        "expected only its own listener on HTTP port 80"
    )

    attached = elbv2.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0]
    assert attached["LoadBalancerArns"] == [lb], (
        f"the target group is attached to {len(attached['LoadBalancerArns'])} load balancer(s), "
        "expected exactly the one whose listener forwards to it"
    )

    cluster = ecs.create_cluster(clusterName=label, tags=tags_ecs)["cluster"]["clusterArn"]
    ctx.on_cleanup(_tolerant(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    revision = ecs.register_task_definition(
        family=label, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=tags_ecs,
        containerDefinitions=[{
            "name": _NAME, "image": _IMAGE, "essential": True,
            "portMappings": [{"containerPort": _CONTAINER_PORT, "protocol": "tcp"}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]

    def _forget_revision(arn=revision):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_forget_revision)

    service = f"{label}-svc"
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=revision, desiredCount=0,
        launchType="FARGATE", tags=tags_ecs,
        loadBalancers=[{"targetGroupArn": tg, "containerName": _NAME,
                        "containerPort": _CONTAINER_PORT}],
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [sg], "assignPublicIp": "DISABLED"}},
    )
    ctx.on_cleanup(lambda c=cluster, s=service: _end_service(ecs, c, s))

    rows = ecs.describe_services(cluster=cluster, services=[service])["services"]
    assert [r["status"] for r in rows] == ["ACTIVE"], (
        f"the service reads back as {[r['status'] for r in rows]!r}, expected ACTIVE"
    )
    bindings = [(b["targetGroupArn"] == tg, b["containerName"], b["containerPort"])
                for b in rows[0]["loadBalancers"]]
    assert bindings == [(True, _NAME, _CONTAINER_PORT)], (
        f"the service holds bindings (own group, container, port) {bindings!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
