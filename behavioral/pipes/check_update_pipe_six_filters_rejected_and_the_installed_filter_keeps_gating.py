"""update-pipe-six-filters-rejected-and-the-installed-filter-keeps-gating."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-six-filters-rejected-and-the-installed-filter-keeps-gating"
GROUP = "filtering"
SERVICES = ["pipes"]

_PIPE_WAIT_S = 420.0
_ARRIVAL_WAIT_S = 180.0
# FilterCriteria.Filters' fixed length bound in the API model (max 5), the same in every account.
_MAX_FILTERS = 5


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused but was accepted: {result!r}")


def _settled(ctx, pipes, name: str) -> dict:
    """DescribePipe once the pipe is RUNNING again."""
    deadline = time.monotonic() + min(_PIPE_WAIT_S, max((ctx.time_left() or 900.0) - 90, 30))
    pause = 2.0
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "RUNNING":
            return desc
        assert not desc["CurrentState"].endswith("FAILED"), (
            f"pipe went to {desc['CurrentState']!r}: {desc.get('StateReason')!r}"
        )
        assert time.monotonic() < deadline, (
            f"pipe stayed {desc['CurrentState']!r} and never reached RUNNING"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove_pipe(pipes, name: str) -> None:
    """DeletePipe, then poll until the pipe is gone."""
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
            raise AssertionError(f"pipe {name!r} still describes 240s after DeletePipe")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _patterns(kinds: list[str]) -> dict:
    return {"Filters": [{"Pattern": json.dumps({"body": {"kind": [k]}})} for k in kinds]}


def _stored_kinds(desc: dict) -> list[str]:
    filters = desc["SourceParameters"]["FilterCriteria"]["Filters"]
    return [json.loads(f["Pattern"])["body"]["kind"][0] for f in filters]


def _collect(sqs, url: str) -> list[str]:
    """Kinds of the source records now on the target queue, removed once read."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    kinds = []
    for m in resp.get("Messages", []):
        kinds.append(json.loads(json.loads(m["Body"])["body"])["kind"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return kinds


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe with six filter patterns is refused by the API's fixed five-pattern bound (part
    of this check's identity, not a quota) and the installed pattern keeps gating; five patterns
    are accepted and the newly added one admits its records.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_FilterCriteria.html
    """
    pipes = ctx.client("pipes")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    queues = {}
    for side in ("in", "out"):
        url = sqs.create_queue(
            QueueName=ctx.unique_name(f"sim2real-pipesix-{side}-"), tags={"sim2real": CHECK}
        )["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["QueueArn"]
        )["Attributes"]["QueueArn"]
        queues[side] = (url, arn)
    src_url, src_arn = queues["in"]
    dst_url, dst_arn = queues["out"]

    role = ctx.unique_name("sim2real-pipesix-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="move", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": src_arn},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dst_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="move"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-pipesix-")
    batch = {"SqsQueueParameters": {"BatchSize": 1}}
    for attempt in range(8):  # the new role can take a few seconds to become assumable
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, Source=src_arn, Target=dst_arn,
                SourceParameters={**batch, "FilterCriteria": _patterns(["k0"])},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    ctx.on_cleanup(lambda: _remove_pipe(pipes, name))
    _settled(ctx, pipes, name)

    six = [f"k{i}" for i in range(_MAX_FILTERS + 1)]
    code, message = _refused(lambda: pipes.update_pipe(
        Name=name, RoleArn=role_arn,
        SourceParameters={**batch, "FilterCriteria": _patterns(six)},
    ))
    assert (code, message) == (
        "ValidationException",
        f"[array is too long: must have at most {_MAX_FILTERS} elements but instance has "
        f"{len(six)} elements]",
    ), (
        f"six filter patterns gave {(code, message)!r}"
    )
    kept = _settled(ctx, pipes, name)
    assert _stored_kinds(kept) == ["k0"], (
        f"the refused update must leave the one installed pattern, DescribePipe has "
        f"{kept['SourceParameters']!r}"
    )

    # The installed pattern still gates: k0 arrives, k5 (only in the refused six) does not.
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "k0"}))
    seen: list[str] = []
    start = time.monotonic()
    while "k0" not in seen:
        assert time.monotonic() - start < _ARRIVAL_WAIT_S, (
            f"the record the installed pattern admits never arrived; kinds seen {seen!r}"
        )
        seen.extend(_collect(sqs, dst_url))
    latency = time.monotonic() - start
    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "k5"}))
    window_end = time.monotonic() + max(10.0, 3.0 * latency)
    late: list[str] = []
    while time.monotonic() < window_end:
        late.extend(_collect(sqs, dst_url))
    assert "k5" not in late, (
        f"a record matching only a pattern of the refused update reached the target: {late!r}"
    )

    # The legal neighbour at the limit: five patterns are accepted, stored and installed.
    five = six[:_MAX_FILTERS]
    pipes.update_pipe(
        Name=name, RoleArn=role_arn, SourceParameters={**batch, "FilterCriteria": _patterns(five)}
    )
    stored = _settled(ctx, pipes, name)
    assert sorted(_stored_kinds(stored)) == five, (
        f"five patterns should be stored after the accepted update, got {stored['SourceParameters']!r}"
    )
    # k4 matches only a newly added pattern; a copy polled before the new filter is live is
    # dropped by the old one, so a fresh copy is sent each round until one arrives.
    after: list[str] = []
    start = time.monotonic()
    while "k4" not in after:
        assert time.monotonic() - start < _ARRIVAL_WAIT_S, (
            f"a record matching only a pattern of the accepted update never arrived; kinds seen "
            f"{after!r}"
        )
        sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"kind": "k4"}))
        round_end = time.monotonic() + 20
        while "k4" not in after and time.monotonic() < round_end:
            after.extend(_collect(sqs, dst_url))
    assert "k5" not in late + after, (
        f"k5 matches no installed pattern yet reached the target: {late + after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
