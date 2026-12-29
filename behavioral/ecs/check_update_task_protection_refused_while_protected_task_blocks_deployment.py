"""update-task-protection-refused-while-protected-task-blocks-deployment."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-task-protection-refused-while-protected-task-blocks-deployment"
GROUP = "task-protection"
SERVICES = ["ecs"]

# AWS-published Amazon Linux image, pinned by its manifest-list digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "25794959aab7b0b78fc72e6d4efc8231edb514e90b776be67dd693d2f7ecbd84"
)
_TAG = {"key": "sim2real", "value": CHECK}
_EC2_TAG = {"Key": "sim2real", "Value": CHECK}
_BUDGET_S = 900


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    return time.monotonic() + cap


def _until(ctx, read, done, what: str, cap_s: float = _BUDGET_S):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    end = _deadline(ctx, cap_s)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _ec2_retry_dependency(fn) -> None:
    """Retry a network delete that a released task interface may still hold, with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _network(ctx, ec2) -> tuple[str, str]:
    """A VPC of the check's own with one public subnet and a security group with no ingress."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_EC2_TAG]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _ec2_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: _ec2_retry_dependency(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _ec2_retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet)),
                             "InvalidSubnetID.NotFound"))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-tp-sg-"), Description="sim2real task protection",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _ec2_retry_dependency(lambda: ec2.delete_security_group(GroupId=sg)),
                             "InvalidGroup.NotFound"))
    return subnet, sg


def _register(ctx, ecs, family: str, marker: str) -> str:
    arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=[_TAG],
        containerDefinitions=[{
            "name": "sleeper", "image": _IMAGE, "essential": True,
            "command": ["sleep", "3600"],
            "environment": [{"name": "REVISION_MARKER", "value": marker}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn])["failures"]
        if failures:
            raise AssertionError(f"deleting a task definition revision failed: {failures!r}")

    ctx.on_cleanup(_drop)
    return arn


def _delete_service(ctx, ecs, cluster: str, service: str) -> None:
    """Delete the service, then wait for it and every task it ran to be gone."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _until(ctx, lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
           lambda s: not s or s[0]["status"] == "INACTIVE", "the service to become INACTIVE", 300)
    _until(ctx, lambda: ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
           + ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"],
           lambda arns: all(t["lastStatus"] == "STOPPED" for t in
                            (ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"] if arns else [])),
           "every task of the cluster to reach STOPPED", 300)


def _service(ecs, cluster: str, service: str) -> dict:
    return ecs.describe_services(cluster=cluster, services=[service])["services"][0]


def _service_task_arns(ecs, cluster: str, service: str) -> list[str]:
    return sorted(ecs.list_tasks(cluster=cluster, serviceName=service,
                                 desiredStatus="RUNNING")["taskArns"])


def _service_task_ids(ecs, cluster: str, service: str) -> list[str]:
    return [a.rsplit("/", 1)[-1] for a in _service_task_arns(ecs, cluster, service)]


def _task(ecs, cluster: str, task_id: str) -> dict:
    return ecs.describe_tasks(cluster=cluster, tasks=[task_id])["tasks"][0]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """While a protected task holds a service deployment from steady state, UpdateTaskProtection
    returns a DEPLOYMENT_BLOCKED failure for it; unprotecting it lets the deployment replace it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/api_failures_messages.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-scale-in-protection.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    subnet, sg = _network(ctx, ec2)

    cluster = ctx.unique_name("sim2real-tp-")
    ecs.create_cluster(clusterName=cluster, tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-tp-")
    first = _register(ctx, ecs, family, "first")
    second = _register(ctx, ecs, family, "second")

    service = ctx.unique_name("sim2real-tp-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=first, desiredCount=1,
        launchType="FARGATE", tags=[_TAG],
        # With no headroom above 100% the old task must stop before its replacement starts.
        deploymentConfiguration={"minimumHealthyPercent": 0, "maximumPercent": 100,
                                 "deploymentCircuitBreaker": {"enable": False, "rollback": False}},
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_service(ctx, ecs, cluster, service),
                             "ServiceNotFoundException", "ClusterNotFoundException"))

    _until(ctx, lambda: _service(ecs, cluster, service),
           lambda s: s["runningCount"] == 1 and len(s["deployments"]) == 1
           and s["deployments"][0]["rolloutState"] == "COMPLETED",
           "the service's first deployment to complete with one running task")
    arns = _service_task_arns(ecs, cluster, service)
    assert len(arns) == 1, f"the steady service runs {len(arns)} tasks, expected 1"
    task_arn = re.compile(
        rf"^arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:\d{{12}}:task/{re.escape(cluster)}/([0-9a-f]{{32}})$"
    )
    shaped = task_arn.match(arns[0])
    assert shaped, (
        f"ListTasks named a task ARN of {len(arns[0])} characters that is not the long "
        f"task/<cluster>/<32-hex id> form in this region"
    )
    old = shaped.group(1)

    granted = ecs.update_task_protection(cluster=cluster, tasks=[old], protectionEnabled=True,
                                         expiresInMinutes=60)
    ctx.on_cleanup(lambda: ecs.update_task_protection(cluster=cluster, tasks=[old],
                                                      protectionEnabled=False))
    assert granted["failures"] == [], f"protecting a steady task failed: {granted['failures']!r}"
    assert [p["taskArn"].rsplit("/", 1)[-1] for p in granted["protectedTasks"]] == [old], (
        f"protectedTasks named {granted['protectedTasks']!r}, expected only the service's task"
    )

    ecs.update_service(cluster=cluster, service=service, taskDefinition=second)

    # The deployment is blocked once the scheduler has tried and failed to stop the protected
    # task; each attempt re-sends the same protection, so the attempts back off and stay few.
    observed = []
    blocked = None
    end = _deadline(ctx, 600)
    delay = 2.0
    for _ in range(25):
        resp = ecs.update_task_protection(cluster=cluster, tasks=[old], protectionEnabled=True,
                                          expiresInMinutes=60)
        observed.append({"protected": len(resp["protectedTasks"]), "failures": resp["failures"]})
        if resp["failures"] or time.monotonic() > end:
            blocked = resp
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)
    assert blocked is not None and blocked["failures"], (
        f"UpdateTaskProtection never reported the task blocking the deployment: {observed!r}"
    )
    assert blocked["protectedTasks"] == [], (
        f"a refused protection still listed protected tasks: {blocked['protectedTasks']!r}"
    )
    assert len(blocked["failures"]) == 1, f"expected one failure, got {blocked['failures']!r}"
    failure = blocked["failures"][0]
    assert failure["arn"].rsplit("/", 1)[-1] == old, (
        f"the failure names task id {failure['arn'].rsplit('/', 1)[-1]!r}, not the protected one"
    )
    assert failure["reason"] == "DEPLOYMENT_BLOCKED", (
        f"the failure reason was {failure['reason']!r} (detail {failure.get('detail')!r}), "
        f"expected DEPLOYMENT_BLOCKED; calls observed {observed!r}"
    )

    held = _task(ecs, cluster, old)
    assert held["lastStatus"] == "RUNNING" and held["desiredStatus"] == "RUNNING", (
        f"the protected task moved to {held['lastStatus']!r}/{held['desiredStatus']!r} while blocked"
    )
    current = ecs.get_task_protection(cluster=cluster, tasks=[old])["protectedTasks"]
    assert [p["protectionEnabled"] for p in current] == [True], (
        f"GetTaskProtection reports {current!r}; the earlier protection should still hold"
    )

    released = ecs.update_task_protection(cluster=cluster, tasks=[old], protectionEnabled=False)
    assert released["failures"] == [], f"unprotecting the blocking task failed: {released['failures']!r}"

    done = _until(ctx, lambda: _service(ecs, cluster, service),
                  lambda s: len(s["deployments"]) == 1 and s["deployments"][0]["rolloutState"] == "COMPLETED"
                  and s["runningCount"] == 1,
                  "the second deployment to complete once the task was unprotected")
    assert done["deployments"][0]["taskDefinition"] == second, (
        f"the completed deployment runs {done['deployments'][0]['taskDefinition'].rsplit('/', 1)[-1]!r}, "
        f"expected the second revision"
    )
    stopped = _until(ctx, lambda: _task(ecs, cluster, old), lambda t: t["lastStatus"] == "STOPPED",
                     "the unprotected task to stop")
    assert stopped["desiredStatus"] == "STOPPED", f"the replaced task wants {stopped['desiredStatus']!r}"
    now = _service_task_ids(ecs, cluster, service)
    assert len(now) == 1 and now[0] != old, f"after the deployment the service runs {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
