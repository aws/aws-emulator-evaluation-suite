"""create-pipe-ecs-target-sixth-placement-strategy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-ecs-target-sixth-placement-strategy-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1c4790c50f55b2e7b1640de5c0f064f76065d52f81182763b54f968853fc34a3"
)
_TAG = {"sim2real": "pipes-ecs-placement"}

# Five distinct rules, the documented maximum per task, in the order ECS applies them.
_FIVE = [
    {"type": "spread", "field": "attribute:ecs.availability-zone"},
    {"type": "spread", "field": "instanceId"},
    {"type": "binpack", "field": "memory"},
    {"type": "binpack", "field": "cpu"},
    {"type": "random"},
]
_SIXTH = {"type": "spread", "field": "attribute:ecs.instance-type"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _gone_on(*codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def wrap(undo):
        def run_undo() -> None:
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] in codes:
                    return
                raise

        return run_undo

    return wrap


def _pipe_role(ctx, iam, queue_arn: str, task_def_arn: str, cluster_arn: str) -> str:
    """An execution role pipes may assume, reading the source queue and running the task."""
    name = ctx.unique_name("sim2real-pipes-ecsplc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "pipes.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_on("NoSuchEntity")(lambda: iam.delete_role(RoleName=name)))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": queue_arn},
            {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": task_def_arn,
             "Condition": {"ArnEquals": {"ecs:cluster": cluster_arn}}},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pipe-access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_on("NoSuchEntity")(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe-access")))
    return arn


def _create_while_role_settles(pipes, **kwargs) -> dict:
    """CreatePipe, retried a bounded number of times while a new role is not yet assumable."""
    for attempt in range(10):
        try:
            return pipes.create_pipe(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "role" not in msg.lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _poll_state(ctx, pipes, name: str, want: str) -> dict:
    """DescribePipe until CurrentState is ``want``; raises on a failed state or the deadline."""
    deadline = time.monotonic() + min(180.0, max(10.0, (ctx.time_left() or 180.0) - 60.0))
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == want:
            return desc
        assert not state.endswith("FAILED"), f"pipe {name} reached {state!r}, expected {want!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} still {state!r}, expected {want!r}")
        time.sleep(2)


def _issue_delete(pipes, name: str) -> None:
    """Backstop: issue DeletePipe once; not-found means it is already gone."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS task target takes at most five placement strategy rules: five are kept in order,
    a sixth is refused on create and on update, and the refused pipe never exists.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetEcsTaskParameters.html
    """
    pipes = ctx.client("pipes")
    sqs = ctx.client("sqs")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")

    qname = ctx.unique_name("sim2real-pipes-ecsplc-src-")[:80]
    qurl = sqs.create_queue(QueueName=qname, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_gone_on("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")(
        lambda: sqs.delete_queue(QueueUrl=qurl)))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    cname = ctx.unique_name("sim2real-pipes-ecsplc-cl-")
    cluster_arn = ecs.create_cluster(
        clusterName=cname, tags=[{"key": k, "value": v} for k, v in _TAG.items()]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_gone_on("ClusterNotFoundException")(lambda: ecs.delete_cluster(cluster=cname)))

    family = ctx.unique_name("sim2real-pipes-ecsplc-td-")
    td_arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "noop", "image": _IMAGE, "memory": 64, "essential": True,
                               "command": ["true"]}],
        tags=[{"key": k, "value": v} for k, v in _TAG.items()],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_task_def(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_task_def)

    role_arn = _pipe_role(ctx, iam, qarn, td_arn, cluster_arn)

    def target_params(strategies: list) -> dict:
        return {"EcsTaskParameters": {"TaskDefinitionArn": td_arn, "TaskCount": 1,
                                      "LaunchType": "EC2", "PlacementStrategy": strategies}}

    kept = ctx.unique_name("sim2real-pipes-ecsplc-ok-")[:64]
    _create_while_role_settles(
        pipes, Name=kept, RoleArn=role_arn, Source=qarn, Target=cluster_arn,
        DesiredState="STOPPED", TargetParameters=target_params(_FIVE), Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _issue_delete(pipes, kept))
    desc = _poll_state(ctx, pipes, kept, "STOPPED")
    echoed = desc["TargetParameters"]["EcsTaskParameters"]["PlacementStrategy"]
    assert echoed == _FIVE, f"five placement rules read back as {echoed!r}, expected {_FIVE!r}"

    refused = ctx.unique_name("sim2real-pipes-ecsplc-six-")[:64]
    got = _refusal(lambda: pipes.create_pipe(
        Name=refused, RoleArn=role_arn, Source=qarn, Target=cluster_arn, DesiredState="STOPPED",
        TargetParameters=target_params(_FIVE + [_SIXTH]), Tags=_TAG,
    ))
    ctx.on_cleanup(lambda: _issue_delete(pipes, refused))
    too_long = f"[array is too long: must have at most {len(_FIVE)} elements but instance has {len(_FIVE) + 1} elements]"
    assert got == ("ValidationException", too_long), (
        f"CreatePipe with six placement rules gave {got!r}, expected ValidationException {too_long!r}"
    )

    missing = _refusal(lambda: pipes.describe_pipe(Name=refused))
    assert missing[0] == "NotFoundException" and "does not exist" in missing[1], (
        f"the refused pipe must not exist; DescribePipe gave {missing!r}"
    )

    upd = _refusal(lambda: pipes.update_pipe(
        Name=kept, RoleArn=role_arn, DesiredState="STOPPED",
        TargetParameters=target_params(_FIVE + [_SIXTH]),
    ))
    assert upd == ("ValidationException", too_long), (
        f"UpdatePipe to six placement rules gave {upd!r}, expected ValidationException {too_long!r}"
    )

    after = _poll_state(ctx, pipes, kept, "STOPPED")
    still = after["TargetParameters"]["EcsTaskParameters"]["PlacementStrategy"]
    assert still == _FIVE, f"after the refused update the rules read {still!r}, expected {_FIVE!r}"

    pipes.delete_pipe(Name=kept)
    deadline = time.monotonic() + min(150.0, max(10.0, (ctx.time_left() or 150.0) - 60.0))
    while True:
        try:
            pipes.describe_pipe(Name=kept)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {kept} still present after DeletePipe")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
