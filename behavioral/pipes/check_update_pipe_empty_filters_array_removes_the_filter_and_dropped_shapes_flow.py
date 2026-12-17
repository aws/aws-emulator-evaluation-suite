"""update-pipe-empty-filters-array-removes-the-filter-and-dropped-shapes-flow."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-empty-filters-array-removes-the-filter-and-dropped-shapes-flow"
GROUP = "filtering"
SERVICES = ["pipes"]

_PIPE_WAIT_S = 420.0
_DELIVERY_WAIT_S = 150.0
_PROBE_WAIT_S = 600.0
_PROBE_EVERY_S = 20.0


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_state(ctx, pipes, name: str, want: str) -> dict:
    """Poll DescribePipe until CurrentState is ``want``; a *_FAILED state ends the wait."""
    deadline = time.monotonic() + min(_PIPE_WAIT_S, max((ctx.time_left() or 900.0) - 90, 30))
    pause = 2.0
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == want:
            return desc
        assert not state.endswith("FAILED"), (
            f"pipe reached {state!r} while waiting for {want!r}: {desc.get('StateReason')!r}"
        )
        assert time.monotonic() < deadline, f"pipe still {state!r}, never reached {want!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe and wait until DescribePipe no longer finds it."""
    deadline = time.monotonic() + 240
    pause = 2.0
    for attempt in range(6):
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            # A pipe still creating or updating refuses DeletePipe until it settles.
            if code != "ConflictException" or attempt == 5:
                raise
            time.sleep(5 * (attempt + 1))
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still present 240s after DeletePipe")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _make_role(ctx, iam, source_arn: str, target_arn: str) -> str:
    """An execution role that may read the source queue and send to the target queue."""
    role = ctx.unique_name("sim2real-pipefilt-role-")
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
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
    iam.put_role_policy(RoleName=role, PolicyName="queues", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="queues"),
                  "NoSuchEntity")
    )
    return arn


def _make_queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _drain(sqs, url: str) -> list[str]:
    """Bodies currently readable on the target queue, deleted as they are read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    bodies = []
    for m in got.get("Messages", []):
        bodies.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


def _records(bodies: list[str]) -> list[dict]:
    """The source message body carried inside each delivered SQS record."""
    return [json.loads(json.loads(b)["body"]) for b in bodies]


def _kinds(bodies: list[str]) -> list[str]:
    return [r["kind"] for r in _records(bodies)]


def _await_kind(sqs, url: str, kind: str, seen: list[str]) -> float:
    start = time.monotonic()
    while kind not in seen:
        assert time.monotonic() - start < _DELIVERY_WAIT_S, (
            f"no record of kind {kind!r} reached the target; kinds seen {seen!r}"
        )
        seen.extend(_kinds(_drain(sqs, url)))
    return time.monotonic() - start


def _kinds_over(sqs, url: str, latency_s: float) -> list[str]:
    """Every kind delivered over max(10 s, 3 x the measured control latency)."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list[str] = []
    while True:
        seen.extend(_kinds(_drain(sqs, url)))
        if time.monotonic() >= deadline:
            return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe with FilterCriteria holding an empty Filters array removes the pipe's filter:
    a record shape the filter dropped while it was installed reaches the target afterwards.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_FilterCriteria.html
    """
    pipes = ctx.client("pipes")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    src_url, src_arn = _make_queue(ctx, sqs, "sim2real-pipefilt-src-")
    dst_url, dst_arn = _make_queue(ctx, sqs, "sim2real-pipefilt-dst-")
    role_arn = _make_role(ctx, iam, src_arn, dst_arn)

    name = ctx.unique_name("sim2real-pipefilt-")
    pattern = {"body": {"kind": ["keep"]}}
    sqs_params = {"BatchSize": 1}
    # IAM propagation: the role may not be assumable for a few seconds after creation.
    for attempt in range(8):
        try:
            pipes.create_pipe(
                Name=name,
                RoleArn=role_arn,
                Source=src_arn,
                Target=dst_arn,
                SourceParameters={
                    "SqsQueueParameters": sqs_params,
                    "FilterCriteria": {"Filters": [{"Pattern": json.dumps(pattern)}]},
                },
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    ctx.on_cleanup(lambda: _delete_pipe(pipes, name))
    created = _wait_state(ctx, pipes, name, "RUNNING")
    filters = created["SourceParameters"]["FilterCriteria"]["Filters"]
    assert [json.loads(f["Pattern"]) for f in filters] == [pattern], (
        f"the created pipe should carry exactly the one installed pattern, got {filters!r}"
    )

    seen: list[str] = []
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "keep", "n": 1}))
    latency = _await_kind(sqs, dst_url, "keep", seen)
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "other", "n": 2}))
    late = _kinds_over(sqs, dst_url, latency)
    assert "other" not in late, (
        f"a record the installed filter excludes reached the target: kinds {late!r}"
    )

    pipes.update_pipe(
        Name=name,
        RoleArn=role_arn,
        SourceParameters={"SqsQueueParameters": sqs_params, "FilterCriteria": {"Filters": []}},
    )
    updated = _wait_state(ctx, pipes, name, "RUNNING")
    assert "FilterCriteria" not in updated["SourceParameters"], (
        f"an empty Filters array should leave the pipe with no filter, DescribePipe shows "
        f"{updated['SourceParameters']!r}"
    )

    # The pollers pick up an update some time after RUNNING, so probes are sent until one lands.
    sent: list[int] = []
    arrived: list[dict] = []
    deadline = time.monotonic() + min(_PROBE_WAIT_S, max((ctx.time_left() or 900.0) - 120, 60))
    while not arrived:
        assert time.monotonic() < deadline, (
            f"none of the {len(sent)} records of kind 'other' sent after the filter was removed "
            f"reached the target"
        )
        n = 100 + len(sent)
        sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "other", "n": n}))
        sent.append(n)
        until = time.monotonic() + _PROBE_EVERY_S
        while time.monotonic() < until and not arrived:
            arrived.extend(_records(_drain(sqs, dst_url)))
    assert {r["kind"] for r in arrived} == {"other"}, (
        f"only records of kind 'other' were sent after the update, the target got {arrived!r}"
    )
    assert {r["n"] for r in arrived} <= set(sent), (
        f"the record the filter dropped before the update must stay dropped; target got "
        f"{arrived!r} while the probes sent were {sent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
