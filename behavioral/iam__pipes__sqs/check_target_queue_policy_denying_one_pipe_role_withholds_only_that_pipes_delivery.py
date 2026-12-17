"""target-queue-policy-denying-one-pipe-role-withholds-only-that-pipes-delivery."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-queue-policy-denying-one-pipe-role-withholds-only-that-pipes-delivery"
GROUP = "permission-chains"
SERVICES = ["iam", "pipes", "sqs"]

_TAG = {"sim2real": "pipes-role-identity"}


def _gone(fn, *codes: str):
    """A cleanup that runs ``fn`` and treats only the named not-found codes as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_it


def _until(probe, what: str, budget_s: float, step_s: float = 2.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(step_s)


def _queue(sqs, ctx, prefix: str, attributes: dict | None = None):
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), Attributes=attributes or {}, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_gone(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:sim2real-[\w-]+", arn), (
        f"queue ARN has an unexpected shape: {arn!r}"
    )
    return url, arn


def _pipe_role(iam, ctx, source_arn: str, target_arn: str):
    name = ctx.unique_name("sim2real-xsvc-piperole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": source_arn},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": target_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="pipe-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="pipe-access"),
                         "NoSuchEntity"))
    assert re.fullmatch(r"AROA[A-Z0-9]{12,}", role["RoleId"]), f"role id has an unexpected shape: {role['RoleId']!r}"
    return role


def _wait_pipes_gone(pipes, names: list) -> None:
    """After the deletes ran, wait until every named pipe stops describing, so its role outlives it."""
    deadline = time.monotonic() + 45
    for name in names:
        while True:
            try:
                pipes.describe_pipe(Name=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    break
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"pipe {name} still exists 45s into teardown")
            time.sleep(2)


def _running_pipe(pipes, ctx, pending: list, role_arn: str, source_arn: str, target_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-pipe-")
    pending.append(name)
    ctx.on_cleanup(_gone(lambda n=name: pipes.delete_pipe(Name=n), "NotFoundException"))
    for attempt in range(10):
        try:
            pipes.create_pipe(Name=name, RoleArn=role_arn, Source=source_arn, Target=target_arn,
                              SourceParameters={"SqsQueueParameters": {"BatchSize": 1}}, Tags=_TAG)
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it to the pipes service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def state():
        st = pipes.describe_pipe(Name=name)["CurrentState"]
        assert st not in ("CREATE_FAILED", "START_FAILED"), f"pipe {name} reached {st!r}"
        return st == "RUNNING"

    _until(state, f"pipe {name} reaching RUNNING", 300)
    return name


def _drain(sqs, url: str) -> list:
    """Receive and delete what the queue holds now, as ``(record, SenderId)`` pairs."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                              MessageSystemAttributeNames=["SenderId"]).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [(json.loads(m["Body"]), m["Attributes"]["SenderId"]) for m in got]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe calls its target as a session of the role named on the pipe: a target queue policy
    denying that role withholds only its pipe's records, and lifting the deny lets them through.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-permissions.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    target_url, target_arn = _queue(sqs, ctx, "sim2real-xsvc-pipetgt-")
    denied_src_url, denied_src_arn = _queue(sqs, ctx, "sim2real-xsvc-pipesrc-d-", {"VisibilityTimeout": "10"})
    open_src_url, open_src_arn = _queue(sqs, ctx, "sim2real-xsvc-pipesrc-o-", {"VisibilityTimeout": "10"})

    denied_role = _pipe_role(iam, ctx, denied_src_arn, target_arn)
    open_role = _pipe_role(iam, ctx, open_src_arn, target_arn)

    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyOnePipeRole", "Effect": "Deny", "Principal": {"AWS": denied_role["Arn"]},
        "Action": "sqs:SendMessage", "Resource": target_arn,
    }]}
    for attempt in range(10):
        try:
            sqs.set_queue_attributes(QueueUrl=target_url, Attributes={"Policy": json.dumps(deny)})
            break
        except ClientError as exc:
            # A policy naming a role IAM has not yet propagated is refused as an invalid principal.
            if exc.response["Error"]["Code"] != "InvalidAttributeValue" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    pending: list = []
    ctx.on_cleanup(lambda: _wait_pipes_gone(pipes, pending))
    _running_pipe(pipes, ctx, pending, denied_role["Arn"], denied_src_arn, target_arn)
    _running_pipe(pipes, ctx, pending, open_role["Arn"], open_src_arn, target_arn)

    denied_marker, open_marker = f"denied-{uuid.uuid4()}", f"open-{uuid.uuid4()}"
    sqs.send_message(QueueUrl=denied_src_url, MessageBody=denied_marker)
    sqs.send_message(QueueUrl=open_src_url, MessageBody=open_marker)

    seen: list = []

    def arrived(marker):
        seen.extend(_drain(sqs, target_url))
        return [s for r, s in seen if r.get("body") == marker]

    start = time.monotonic()
    open_senders = _until(lambda: arrived(open_marker), "delivery through the pipe whose role is not denied", 240)
    latency = time.monotonic() - start
    assert all(s.startswith(open_role["RoleId"] + ":") for s in open_senders), (
        f"the delivered record's SenderId is not a session of the pipe's own role: {len(open_senders)} "
        f"sender(s), shapes {[re.sub(r'[A-Z0-9]', 'X', s.split(':')[0]) for s in open_senders]!r}"
    )

    window = max(30.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, target_url))
    leaked = [r.get("body") for r, _ in seen if r.get("body") == denied_marker]
    assert leaked == [], f"{len(leaked)} record(s) reached the target through the denied role in {window:.0f}s"

    sqs.set_queue_attributes(QueueUrl=target_url, Attributes={"Policy": ""})
    released = _until(lambda: arrived(denied_marker), "delivery after the deny was lifted", 420)
    assert all(s.startswith(denied_role["RoleId"] + ":") for s in released), (
        "after the deny was lifted the record arrived under a principal that is not the pipe's role session"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
