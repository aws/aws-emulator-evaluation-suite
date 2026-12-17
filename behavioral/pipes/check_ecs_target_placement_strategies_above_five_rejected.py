"""ecs-target-placement-strategies-above-five-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-target-placement-strategies-above-five-rejected"
GROUP = "ecs-target-limits"
SERVICES = ["pipes"]

_TAG = {"sim2real": "ecs-strategy-limit"}
# AWS-published Amazon Linux 2023 image, pinned by digest; the task is never started.
_TASK_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _guard(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was expected to be refused but returned {out!r}")


_STRATEGIES = [
    {"type": "spread", "field": "attribute:ecs.availability-zone"},
    {"type": "spread", "field": "instanceId"},
    {"type": "binpack", "field": "memory"},
    {"type": "binpack", "field": "cpu"},
    {"type": "spread", "field": "attribute:ecs.instance-type"},
    {"type": "spread", "field": "attribute:ecs.os-type"},
]


def _strategies(count: int) -> list[dict]:
    return _STRATEGIES[:count]


def _role(ctx, source_arn: str, taskdef_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pipes-ecsstr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned Arn {arn!r} for role {name!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": source_arn,
            },
            {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": taskdef_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pipe-access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _guard(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe-access"), "NoSuchEntity")
    )
    return arn


def _create_pipe(ctx, kwargs: dict) -> dict:
    """CreatePipe, retrying a refusal only while the new role has not yet propagated."""
    pipes = ctx.client("pipes")
    for attempt in range(10):
        try:
            return pipes.create_pipe(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "role" not in msg.lower() or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _delete_pipe(pipes, name: str, wait_s: float = 25.0) -> None:
    """DeletePipe, waiting out an in-flight transition, then poll until it is gone."""
    deadline = time.monotonic() + wait_s
    while True:
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe still present {wait_s:.0f}s after DeletePipe")


def _settle(ctx, name: str) -> dict:
    """Poll DescribePipe until the pipe leaves its CREATING state."""
    pipes = ctx.client("pipes")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(10.0, min(240.0, left - 90.0))
    deadline = time.monotonic() + budget
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] not in ("CREATING", "STARTING", "STOPPING"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} after {budget:.0f}s")
        time.sleep(2)


def _teardown_wait(ctx) -> float:
    """How long an in-body pipe deletion may wait, inside the check's remaining budget."""
    left = ctx.time_left()
    return 180.0 if left is None else max(10.0, min(180.0, left - 60.0))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An ECS task target accepts at most 5 placement strategies: 5 are stored and read back in
    order, 6 are refused with ValidationException and no pipe is created.
    """
    sqs = ctx.client("sqs")
    ecs = ctx.client("ecs")
    pipes = ctx.client("pipes")

    queue = ctx.unique_name("sim2real-pipes-ecsstr-src-")
    url = sqs.create_queue(QueueName=queue, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(
        _guard(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"CreateQueue returned QueueUrl {url!r} for queue {queue!r}"
    )
    source_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}", source_arn), (
        f"GetQueueAttributes returned QueueArn {source_arn!r} for queue {queue!r}"
    )

    cluster = ctx.unique_name("sim2real-pipes-ecsstr-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": k, "value": v} for k, v in _TAG.items()]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_guard(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster)}", cluster_arn
    ), f"CreateCluster returned clusterArn {cluster_arn!r} for cluster {cluster!r}"

    family = ctx.unique_name("sim2real-pipes-ecsstr-")
    taskdef_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        containerDefinitions=[
            {"name": "app", "image": _TASK_IMAGE, "memory": 128, "essential": True, "command": ["true"]}
        ],
        tags=[{"key": k, "value": v} for k, v in _TAG.items()],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_taskdef(arn=taskdef_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_guard(_drop_taskdef, "ClientException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/{re.escape(family)}:[1-9][0-9]*",
        taskdef_arn,
    ), f"RegisterTaskDefinition returned taskDefinitionArn {taskdef_arn!r} for family {family!r}"

    role_arn = _role(ctx, source_arn, taskdef_arn)

    def _request(name: str, count: int) -> dict:
        return {
            "Name": name,
            "RoleArn": role_arn,
            "Source": source_arn,
            "Target": cluster_arn,
            "DesiredState": "STOPPED",
            "TargetParameters": {
                "EcsTaskParameters": {
                    "TaskDefinitionArn": taskdef_arn,
                    "TaskCount": 1,
                    "LaunchType": "EC2",
                    "PlacementStrategy": _strategies(count),
                }
            },
            "Tags": _TAG,
        }

    at_limit = ctx.unique_name("sim2real-pipes-ecsstr-five-")
    _create_pipe(ctx, _request(at_limit, 5))
    ctx.on_cleanup(lambda n=at_limit: _delete_pipe(pipes, n))
    desc = _settle(ctx, at_limit)
    assert desc["CurrentState"] == "STOPPED", f"5-strategy pipe settled in {desc['CurrentState']!r}"
    stored = desc["TargetParameters"]["EcsTaskParameters"]["PlacementStrategy"]
    assert stored == _strategies(5), f"DescribePipe returned strategies {stored!r}, expected the 5 sent"

    over = ctx.unique_name("sim2real-pipes-ecsstr-six-")
    ctx.on_cleanup(lambda n=over: _delete_pipe(pipes, n))
    got = _refusal(lambda: _create_pipe(ctx, _request(over, 6)))
    expected = (
        "ValidationException",
        "[array is too long: must have at most 5 elements but instance has 6 elements]",
    )
    assert got == expected, f"CreatePipe with 6 placement strategies returned {got!r}, expected {expected!r}"

    absent = _refusal(lambda: pipes.describe_pipe(Name=over))
    assert absent == ("NotFoundException", f"Pipe {over} does not exist."), (
        f"DescribePipe of the refused pipe returned {absent!r}"
    )
    listed = [
        p["Name"]
        for page in pipes.get_paginator("list_pipes").paginate(NamePrefix="sim2real-pipes-ecsstr-")
        for p in page["Pipes"]
    ]
    assert at_limit in listed and over not in listed, (
        f"ListPipes shows at-limit pipe: {at_limit in listed}, refused pipe: {over in listed}"
    )
    # Delete before the role the pipe uses is torn down, and prove it gone.
    _delete_pipe(pipes, at_limit, wait_s=_teardown_wait(ctx))
    gone = _refusal(lambda: pipes.describe_pipe(Name=at_limit))
    assert gone == ("NotFoundException", f"Pipe {at_limit} does not exist."), f"DescribePipe after DeletePipe returned {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
