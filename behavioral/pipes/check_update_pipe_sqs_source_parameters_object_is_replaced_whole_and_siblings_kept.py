"""update-pipe-sqs-source-parameters-object-is-replaced-whole-and-siblings-kept."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-sqs-source-parameters-object-is-replaced-whole-and-siblings-kept"
GROUP = "update-semantics"
SERVICES = ["pipes"]

_PATTERN = json.dumps({"body": {"kind": ["order"]}})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-objrepl-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn for {name} has an unexpected form: {arn!r}"
    )
    return url, arn


def _role(ctx, iam, source_arn: str, target_arn: str) -> str:
    name = ctx.unique_name("sim2real-objrepl-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form for {name}: {arn!r}"
    )

    def _drop() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": source_arn,
            },
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": target_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pipe", PolicyDocument=json.dumps(policy))
    return arn


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe and wait until it is gone, so its role outlives it."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still present 150 s after DeletePipe")


def _settled(ctx, pipes, name: str) -> dict:
    """Poll DescribePipe until the pipe rests in STOPPED."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60))
    deadline = time.monotonic() + cap
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "STOPPED":
            return desc
        if desc["CurrentState"].endswith("FAILED"):
            raise AssertionError(f"pipe reached {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} after {cap:.0f} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdatePipe with an SqsQueueParameters object holding only BatchSize replaces the object
    whole: DescribePipe no longer lists the omitted MaximumBatchingWindowInSeconds, while
    FilterCriteria and Description stay.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipe.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")
    _, source_arn = _queue(ctx, sqs, "src")
    _, target_arn = _queue(ctx, sqs, "tgt")
    role_arn = _role(ctx, iam, source_arn, target_arn)

    name = ctx.unique_name("sim2real-objrepl-")
    description = "orders feed with a batching window"
    create = {
        "Name": name,
        "RoleArn": role_arn,
        "Source": source_arn,
        "Target": target_arn,
        "DesiredState": "STOPPED",
        "Description": description,
        "SourceParameters": {
            "SqsQueueParameters": {"BatchSize": 6, "MaximumBatchingWindowInSeconds": 25},
            "FilterCriteria": {"Filters": [{"Pattern": _PATTERN}]},
        },
        "Tags": {"sim2real": CHECK},
    }
    for attempt in range(8):
        try:
            pipes.create_pipe(**create)
            break
        except ClientError as exc:
            # A just-created role can be refused as unassumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_pipe(pipes, name))

    before = _settled(ctx, pipes, name)
    sqs_before = before["SourceParameters"]["SqsQueueParameters"]
    assert sqs_before == {"BatchSize": 6, "MaximumBatchingWindowInSeconds": 25}, (
        f"created SqsQueueParameters read back as {sqs_before!r}"
    )

    pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={"SqsQueueParameters": {"BatchSize": 4}})
    after = _settled(ctx, pipes, name)
    sqs_after = after["SourceParameters"]["SqsQueueParameters"]
    # The omitted batching window is no longer listed in the stored source object.
    assert sqs_after == {"BatchSize": 4}, (
        f"after an update naming only BatchSize 4, SqsQueueParameters read back as {sqs_after!r}; "
        "the batching window of 25 should not survive"
    )
    filters = after["SourceParameters"].get("FilterCriteria", {}).get("Filters")
    assert filters == [{"Pattern": _PATTERN}], (
        f"FilterCriteria, outside the updated object, changed to {filters!r}"
    )
    assert after.get("Description") == description, (
        f"Description, absent from the update, read back as {after.get('Description')!r}"
    )

    # Contrast: an update naming only a top-level field leaves the source object as it was.
    pipes.update_pipe(Name=name, RoleArn=role_arn, Description="orders feed")
    last = _settled(ctx, pipes, name)
    assert last["SourceParameters"]["SqsQueueParameters"] == sqs_after, (
        f"a Description-only update changed SqsQueueParameters from {sqs_after!r} "
        f"to {last['SourceParameters']['SqsQueueParameters']!r}"
    )
    assert last.get("Description") == "orders feed", f"Description read back as {last.get('Description')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
