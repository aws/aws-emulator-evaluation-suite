"""list-pipes-next-token-with-changed-arguments-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipes-next-token-with-changed-arguments-rejected"
GROUP = "pagination"
SERVICES = ["pipes"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _gone(undo, *missing: str):
    """Teardown that raises unless ``undo`` succeeds or answers one of ``missing``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _make_queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-lpt-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), arn
    return url, arn


def _make_role(ctx, iam, source_arn: str, target_arn: str) -> str:
    name = ctx.unique_name("sim2real-lpt-role-")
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


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``fn`` raises; an unexpected success raises too."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected ListPipes to refuse the token, it answered {got.get('Pipes')!r}")


def _names(page: dict) -> list[str]:
    return [p["Name"] for p in page["Pipes"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListPipes NextToken is valid only with the filters that minted it: changing NamePrefix,
    dropping it or adding DesiredState is refused, while the same filters with a new Limit page on.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_ListPipes.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")
    _, src_arn = _make_queue(ctx, sqs, "src")
    _, dst_arn = _make_queue(ctx, sqs, "dst")
    role_arn = _make_role(ctx, iam, src_arn, dst_arn)

    prefix = ctx.unique_name("sim2real-lpt-")
    names = {f"{prefix}-{i}" for i in range(3)}
    for n in sorted(names):
        _create_pipe(ctx, pipes, Name=n, RoleArn=role_arn, Source=src_arn, Target=dst_arn,
                     DesiredState="STOPPED", Tags={"sim2real": CHECK})

    first = pipes.list_pipes(NamePrefix=prefix, Limit=1)
    page1 = _names(first)
    token = first.get("NextToken")
    assert len(page1) == 1 and set(page1) <= names, f"first page with Limit=1 named {page1!r}"
    assert isinstance(token, str) and token, f"three matching pipes but no NextToken: {token!r}"

    invalid = ("ValidationException", "Parameter NextToken is not valid. Reason: Token invalid.")
    other_prefix = sorted(names - set(page1))[0]
    got = _refusal(lambda: pipes.list_pipes(NamePrefix=other_prefix, Limit=1, NextToken=token))
    assert got == invalid, f"token with a different NamePrefix answered {got!r}, expected {invalid!r}"
    got = _refusal(lambda: pipes.list_pipes(Limit=1, NextToken=token))
    assert got == invalid, f"token with NamePrefix dropped answered {got!r}, expected {invalid!r}"
    got = _refusal(lambda: pipes.list_pipes(NamePrefix=prefix, DesiredState="RUNNING", Limit=1,
                                            NextToken=token))
    assert got == invalid, f"token with DesiredState added answered {got!r}, expected {invalid!r}"

    # The refused calls did not spend the token: the minting filters still page on with it.
    same = pipes.list_pipes(NamePrefix=prefix, Limit=1, NextToken=token)
    page2 = _names(same)
    assert len(page2) == 1 and set(page2) <= names - set(page1), (
        f"second page with the minting filters named {page2!r} after page one {page1!r}"
    )
    wider = pipes.list_pipes(NamePrefix=prefix, Limit=2, NextToken=token)
    rest = _names(wider)
    assert set(rest) == names - set(page1) and len(rest) == 2, (
        f"the same filters with Limit=2 returned {rest!r}; expected the two pipes after page one"
    )
    assert not wider.get("NextToken"), "a NextToken came back after the last matching pipe"

    for n in sorted(names):
        _delete_pipe_until_gone(pipes, n, 150.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
