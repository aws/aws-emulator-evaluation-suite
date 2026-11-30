"""run-task-windows-fargate-platform-refuses-firelens-task-definition-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-windows-fargate-platform-refuses-firelens-task-definition-rejected"
GROUP = "platform-capabilities"
SERVICES = ["ecs", "ec2"]

_ROUTER_IMAGE = "public.ecr.aws/aws-observability/aws-for-fluent-bit:stable"
_APP_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_WIN_IMAGE = "public.ecr.aws/aws-observability/aws-for-fluent-bit:windowsservercore-latest"
_RUN_BUDGET_S = 420.0
_WIN_STOP_BUDGET_S = 1200.0
_NET_RETRY_BUDGET_S = 240.0
_FIRELENS_CAPABILITY = "ecs.capability.firelens.fluentbit"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it was accepted: {result!r}")


def _while_dependent(fn, budget_s: float) -> None:
    """Run a network delete, waiting out a DependencyViolation while released interfaces detach."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    fn()


def _stopped(ecs, cluster: str, task_arn: str, budget_s: float, every_s: float) -> dict:
    """Poll DescribeTasks every ``every_s`` seconds until the task is STOPPED and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            return task
        if time.monotonic() > deadline:
            raise AssertionError(
                f"task did not reach STOPPED within {budget_s}s; last status {task['lastStatus']!r}"
            )
        time.sleep(every_s)


def _stop_and_wait(ecs, cluster: str, task_arn: str, budget_s: float, every_s: float) -> None:
    try:
        ecs.stop_task(cluster=cluster, task=task_arn, reason="cleanup")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterException":
            raise
    _stopped(ecs, cluster, task_arn, budget_s, every_s)


def _task_arns(ecs, cluster: str, family: str) -> list[str]:
    arns: list[str] = []
    for status in ("RUNNING", "STOPPED"):
        pages = ecs.get_paginator("list_tasks").paginate(
            cluster=cluster, family=family, desiredStatus=status
        )
        arns.extend(a for page in pages for a in page["taskArns"])
    return arns


def _containers(router_image: str, app_image: str, app_command: list[str] | None, firelens: bool) -> list[dict]:
    """A log router and an app container; with ``firelens`` the router is FireLens and the app logs through it."""
    router: dict = {"name": "log-router", "image": router_image, "essential": True}
    app: dict = {"name": "app", "image": app_image, "essential": True}
    if app_command:
        app["command"] = app_command
    if firelens:
        router["firelensConfiguration"] = {"type": "fluentbit"}
        app["logConfiguration"] = {"logDriver": "awsfirelens", "options": {"Name": "stdout"}}
    return [router, app]


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60))


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """Fargate refuses a FireLens task definition on the Windows platform version 1.0.0 with
    PlatformTaskDefinitionIncompatibilityException and starts nothing, while the same Windows
    task definition without FireLens is accepted and the FireLens containers run on Linux 1.4.0.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fl-")
    ec2_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    ecs_tags = [{"key": "sim2real", "value": CHECK}]
    arn_head = f"arn:aws:ecs:{re.escape(ctx.region)}:{ctx.account}"

    def task_def(family: str, os_family: str, cpu: str, memory: str, containers: list[dict]) -> str:
        arn = ecs.register_task_definition(
            family=family,
            requiresCompatibilities=["FARGATE"],
            networkMode="awsvpc",
            cpu=cpu,
            memory=memory,
            runtimePlatform={"cpuArchitecture": "X86_64", "operatingSystemFamily": os_family},
            containerDefinitions=containers,
            tags=ecs_tags,
        )["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(
            _teardown(lambda: (ecs.deregister_task_definition(taskDefinition=arn),
                               ecs.delete_task_definitions(taskDefinitions=[arn])),
                      "ClientException")
        )
        assert re.fullmatch(rf"{arn_head}:task-definition/{re.escape(family)}:[1-9][0-9]*", arn), (
            f"RegisterTaskDefinition for {family!r} returned an ARN that is not "
            "arn:aws:ecs:<region>:<account>:task-definition/<family>:<revision>"
        )
        return arn

    def check_task_arn(task_arn: str, label: str) -> None:
        assert re.fullmatch(rf"{arn_head}:task/{re.escape(name)}/[0-9a-f]{{32}}", task_arn), (
            f"RunTask returned a {label} task ARN that is not arn:aws:ecs:<region>:<account>:task/<cluster>/<32 hex>"
        )

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available availability zone"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_tags}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda: _while_dependent(lambda: ec2.delete_vpc(VpcId=vpc_id), _NET_RETRY_BUDGET_S),
                  "InvalidVpcID.NotFound")
    )
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": ec2_tags}],
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                  "InvalidInternetGatewayID.NotFound")
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: _while_dependent(
                lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
                _NET_RETRY_BUDGET_S,
            ),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )
    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.61.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _while_dependent(lambda: ec2.delete_subnet(SubnetId=subnet_id), _NET_RETRY_BUDGET_S),
            "InvalidSubnetID.NotFound",
        )
    )

    ecs.create_cluster(clusterName=name, tags=ecs_tags)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    win_family = f"{name}-win"
    plain_family = f"{name}-winplain"
    lin_family = f"{name}-lin"
    win_os = "WINDOWS_SERVER_2019_CORE"
    win_arn = task_def(win_family, win_os, "1024", "2048", _containers(_WIN_IMAGE, _WIN_IMAGE, None, True))
    plain_arn = task_def(plain_family, win_os, "1024", "2048", _containers(_WIN_IMAGE, _WIN_IMAGE, None, False))
    lin_arn = task_def(
        lin_family, "LINUX", "256", "512",
        _containers(_ROUTER_IMAGE, _APP_IMAGE, ["/bin/sh", "-c", "echo routed-line"], True),
    )

    def required(arn: str) -> list[str]:
        described = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
        return sorted(a["name"] for a in described.get("requiresAttributes", []))

    assert _FIRELENS_CAPABILITY in required(win_arn), (
        f"the Windows FireLens task definition should require {_FIRELENS_CAPABILITY!r}; "
        f"it requires {required(win_arn)!r}"
    )
    assert _FIRELENS_CAPABILITY not in required(plain_arn), (
        f"the Windows task definition without FireLens should not require {_FIRELENS_CAPABILITY!r}"
    )

    network = {"awsvpcConfiguration": {"subnets": [subnet_id], "assignPublicIp": "ENABLED"}}
    got = _refusal(
        lambda: ecs.run_task(
            cluster=name,
            taskDefinition=win_arn,
            launchType="FARGATE",
            platformVersion="1.0.0",
            networkConfiguration=network,
        )
    )
    assert got == (
        "PlatformTaskDefinitionIncompatibilityException",
        "One or more of the requested capabilities are not supported.",
    ), f"RunTask of a FireLens task definition on Windows platform 1.0.0 answered {got!r}"
    leaked = _task_arns(ecs, name, win_family)
    assert leaked == [], f"the refused RunTask still left {len(leaked)} task(s) in the cluster"

    # The same Windows task definition without FireLens is accepted on platform 1.0.0.
    accepted = ecs.run_task(
        cluster=name,
        taskDefinition=plain_arn,
        launchType="FARGATE",
        platformVersion="1.0.0",
        networkConfiguration=network,
        tags=ecs_tags,
    )
    assert accepted["failures"] == [], f"RunTask on Windows platform 1.0.0 reported {accepted['failures']!r}"
    assert len(accepted["tasks"]) == 1, f"RunTask started {len(accepted['tasks'])} Windows tasks, expected 1"
    win_task = accepted["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_and_wait(ecs, name, win_task, _budget(ctx, _WIN_STOP_BUDGET_S), 15.0))
    check_task_arn(win_task, "Windows")
    stopping = ecs.stop_task(cluster=name, task=win_task, reason="control accepted")["task"]
    assert stopping["desiredStatus"] == "STOPPED", (
        f"StopTask left the Windows task at desiredStatus {stopping['desiredStatus']!r}"
    )

    # The FireLens containers on the Linux platform are accepted and run to their essential exit.
    started = ecs.run_task(
        cluster=name,
        taskDefinition=lin_arn,
        launchType="FARGATE",
        platformVersion="1.4.0",
        networkConfiguration=network,
        tags=ecs_tags,
    )
    assert started["failures"] == [], f"RunTask on Linux platform 1.4.0 reported {started['failures']!r}"
    assert len(started["tasks"]) == 1, f"RunTask started {len(started['tasks'])} tasks, expected 1"
    task_arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_and_wait(ecs, name, task_arn, _RUN_BUDGET_S, 5.0))
    check_task_arn(task_arn, "Linux")

    task = _stopped(ecs, name, task_arn, _budget(ctx, _RUN_BUDGET_S), 5.0)
    assert task["platformVersion"] == "1.4.0", f"the Linux task ran on {task['platformVersion']!r}"
    assert task.get("stopCode") == "EssentialContainerExited", (
        f"the Linux FireLens task stopped with {task.get('stopCode')!r}: {task.get('stoppedReason')!r}"
    )
    exits = {c["name"]: c.get("exitCode") for c in task["containers"]}
    assert exits.get("app") == 0, f"the app container exit codes were {exits!r}, expected app to exit 0"
    assert _task_arns(ecs, name, lin_family) == [task_arn], (
        "ListTasks for the Linux family should list exactly the task that ran"
    )

    windows = _stopped(ecs, name, win_task, _budget(ctx, _WIN_STOP_BUDGET_S), 15.0)
    platform = (windows["platformVersion"], windows.get("platformFamily"))
    assert platform == ("1.0.0", "Windows-Server-2019-Core"), (
        f"the Windows task ran on {windows['platformVersion']!r} / {windows.get('platformFamily')!r}"
    )
    assert _task_arns(ecs, name, plain_family) == [win_task], (
        "ListTasks for the Windows family without FireLens should list exactly the accepted task"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
