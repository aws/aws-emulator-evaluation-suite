"""update-pipe-keeps-unsent-filter-batch-and-template-in-force."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-keeps-unsent-filter-batch-and-template-in-force"
GROUP = "update"
SERVICES = ["pipes"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_PATTERN = json.dumps({"body": {"kind": ["wanted"]}})
_TEMPLATE = '{"label": "<$.body.label>", "shaped": "by-template"}'


def _gone(undo, *missing: str):
    """Teardown that raises unless ``undo`` succeeds or answers one of ``missing``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _bounded(limit_s: float, ctx) -> float:
    left = ctx.time_left()
    return limit_s if left is None else max(5.0, min(limit_s, left - 20.0))


def _make_queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-upk-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), arn
    return url, arn


def _make_role(ctx, iam, source_arn: str, target_arn: str) -> str:
    name = ctx.unique_name("sim2real-upk-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe-io"), "NoSuchEntity")()
        _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=name, PolicyName="pipe-io", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": target_arn, "Action": "sqs:SendMessage"},
        ],
    }))
    return arn


def _delete_pipe_until_gone(pipes, name: str, budget_s: float) -> None:
    """Delete the pipe, riding out a transition, and poll until DescribePipe answers NotFound."""
    deadline = time.monotonic() + budget_s
    issued = False
    while time.monotonic() < deadline:
        try:
            if not issued:
                pipes.delete_pipe(Name=name)
                issued = True
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException":
                raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still present {budget_s:.0f} s after DeletePipe")


def _create_pipe(ctx, pipes, **kwargs) -> dict:
    """CreatePipe, retried with backoff while the new role is not yet assumable by the service."""
    delay = 1.0
    for attempt in range(10):
        try:
            resp = pipes.create_pipe(**kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(lambda n=kwargs["Name"]: _delete_pipe_until_gone(pipes, n, 45.0))
    return resp


def _settle(ctx, pipes, name: str, done) -> dict:
    """Poll DescribePipe until ``done(desc)`` holds."""
    deadline = time.monotonic() + _bounded(240.0, ctx)
    last = None
    while True:
        last = pipes.describe_pipe(Name=name)
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(
                f"pipe {name} did not settle: CurrentState={last.get('CurrentState')!r} "
                f"StateReason={last.get('StateReason')!r}"
            )
        time.sleep(2)


def _drain(sqs, url: str) -> list[str]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe sent only a new Description keeps the pipe's filter, batch size, input template
    and target: DescribePipe reports them unchanged and the running pipe still filters and shapes.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipe.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    src_url, src_arn = _make_queue(ctx, sqs, "src")
    dst_url, dst_arn = _make_queue(ctx, sqs, "dst")
    role_arn = _make_role(ctx, iam, src_arn, dst_arn)

    name = ctx.unique_name("sim2real-upk-")
    source_params = {
        "FilterCriteria": {"Filters": [{"Pattern": _PATTERN}]},
        "SqsQueueParameters": {"BatchSize": 3},
    }
    _create_pipe(
        ctx, pipes, Name=name, RoleArn=role_arn, Source=src_arn, Target=dst_arn,
        Description="before the update", DesiredState="RUNNING",
        SourceParameters=source_params, TargetParameters={"InputTemplate": _TEMPLATE},
        Tags={"sim2real": CHECK},
    )
    _settle(ctx, pipes, name, lambda d: d["CurrentState"] == "RUNNING")

    upd = pipes.update_pipe(Name=name, RoleArn=role_arn, Description="after the update")
    assert upd["Name"] == name, f"UpdatePipe answered for {upd.get('Name')!r}, expected {name!r}"
    after = _settle(
        ctx, pipes, name,
        lambda d: d["CurrentState"] == "RUNNING" and d.get("Description") == "after the update",
    )

    got_src = after.get("SourceParameters", {})
    assert got_src.get("FilterCriteria") == source_params["FilterCriteria"], (
        f"FilterCriteria after an update that did not send it: {got_src.get('FilterCriteria')!r}"
    )
    assert got_src.get("SqsQueueParameters", {}).get("BatchSize") == 3, (
        f"BatchSize after an update that did not send it: {got_src.get('SqsQueueParameters')!r}"
    )
    got_tmpl = after.get("TargetParameters", {}).get("InputTemplate")
    assert got_tmpl == _TEMPLATE, f"InputTemplate after an update that did not send it: {got_tmpl!r}"
    assert (after["Source"], after["Target"]) == (src_arn, dst_arn), (
        f"Source/Target moved: {after['Source']!r} -> {after['Target']!r}"
    )

    # The unwanted record goes first, so the wanted one's arrival bounds when it would have landed.
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "unwanted", "label": "dropped"}))
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "wanted", "label": "kept"}))

    seen: list[str] = []
    start = time.monotonic()
    deadline = start + _bounded(180.0, ctx)
    while not any('"kept"' in b for b in seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"the wanted record never reached the target; saw {seen!r}")
        seen.extend(_drain(sqs, dst_url))
    latency = time.monotonic() - start
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        seen.extend(_drain(sqs, dst_url))

    shaped = [json.loads(b) for b in seen]
    assert all(s == {"label": "kept", "shaped": "by-template"} for s in shaped), (
        f"target bodies after the update were {shaped!r}; expected only the templated wanted record"
    )

    _delete_pipe_until_gone(pipes, name, 150.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
