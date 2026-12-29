"""policy-principal-cap-per-statement-admits-split-fifty-two-and-rejects-fifty-one-in-one."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-principal-cap-per-statement-admits-split-fifty-two-and-rejects-fifty-one-in-one"
GROUP = "queue-policy-limits"
SERVICES = ["sqs"]

_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_UNRESOLVED = "Invalid value for the parameter Policy."
_TOTAL = 52
_HALF = 26


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _bounded(ctx, call, codes: tuple[str, ...], message: str | None = None):
    """``call()``, repeated with backoff only while it fails with one of ``codes`` (and
    ``message``) because a role or session created moments ago has not reached the service yet."""
    pause, attempt = 1.0, 0
    while True:
        attempt += 1
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] not in codes or (message is not None and err.get("Message") != message):
                raise
            left = ctx.time_left()
            left = 900.0 if left is None else left
            if attempt >= 9 or left < pause + 45:
                raise AssertionError(f"still refused once the role had time to propagate: {err!r}")
            time.sleep(pause)
            pause = min(pause * 2, 16.0)


def _document(queue_arn: str, groups: list[list[str]]) -> str:
    """A queue policy with one SendMessage statement per principal group."""
    statements = [
        {"Sid": f"Senders{n}", "Effect": "Allow", "Principal": {"AWS": group},
         "Action": "sqs:SendMessage", "Resource": queue_arn}
        for n, group in enumerate(groups)
    ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _stored(sqs, url: str) -> dict[str, list[str]]:
    """Each stored statement's Sid mapped to its sorted principal list."""
    raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]
    doc = json.loads(raw["Policy"])
    out = {}
    for statement in doc["Statement"]:
        principals = statement["Principal"]["AWS"]
        out[statement["Sid"]] = sorted([principals] if isinstance(principals, str) else principals)
    return out


def _stored_once(ctx, sqs, url: str, want: dict[str, list[str]]) -> dict[str, list[str]]:
    """The stored statements, re-read until they equal ``want``: a new Policy may reach every
    reader up to a minute after SetQueueAttributes returns."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(90.0, left - 60))
    while True:
        seen = _stored(sqs, url)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The 50-principal policy limit is counted per statement: 52 role sessions split 26 and 26 over
    two statements are stored and the 52nd sender is admitted, while 51 of them in one statement
    are refused with InvalidAttributeValue and the stored split policy stays in force.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-behav-prinsplit-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form: {role_arn!r}"
    )
    partition = role_arn.split(":")[1]

    name = ctx.unique_name("sim2real-behav-prinsplit-q-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{name}", (
        f"the new queue reports ARN {queue_arn!r}"
    )

    sessions = [f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/caller-{i:02d}"
                for i in range(_TOTAL)]
    split = _document(queue_arn, [sessions[:_HALF], sessions[_HALF:]])
    _bounded(ctx, lambda: sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": split}),
             ("InvalidAttributeValue",), _UNRESOLVED)
    expected = {"Senders0": sorted(sessions[:_HALF]), "Senders1": sorted(sessions[_HALF:])}
    stored = _stored_once(ctx, sqs, url, expected)
    assert stored == expected, (
        f"the two-statement policy of {_TOTAL} principals was stored as {stored!r}"
    )

    # The last session sits past the fiftieth principal of the policy; it is admitted only if
    # the second statement is enforced in full.
    last = _bounded(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=f"caller-{_TOTAL - 1:02d}"), ("AccessDenied",))["Credentials"]
    as_last = ctx.client("sqs", creds={
        "aws_access_key_id": last["AccessKeyId"],
        "aws_secret_access_key": last["SecretAccessKey"],
        "aws_session_token": last["SessionToken"],
    })
    body = f"from-session-{_TOTAL - 1}"
    # A new session token can be refused as invalid until it reaches SQS, and the new grant as
    # denied until the policy has propagated.
    sent = _bounded(ctx, lambda: as_last.send_message(QueueUrl=url, MessageBody=body),
                    ("AccessDenied", "InvalidClientTokenId"))
    assert re.fullmatch(r"[0-9a-f-]{36}", sent.get("MessageId", "")), (
        f"SendMessage by the last session returned no message id: {sent!r}"
    )
    got = []
    for _ in range(3):  # a long poll may still come back empty; three bound the wait
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20,
                                  VisibilityTimeout=120).get("Messages", [])
        if got:
            break
    assert [m["Body"] for m in got] == [body], (
        f"the owner received {[m.get('Body') for m in got]!r}, expected the session's message"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=got[0]["ReceiptHandle"])

    merged = _document(queue_arn, [sessions[:51]])
    code, message = _refused(
        lambda: sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": merged}))
    assert (code, message) == (
        "InvalidAttributeValue",
        "Invalid value for the parameter 51 principals were found in a statement from the "
        "submitted policy, max allowed is 50.",
    ), f"51 principals in one statement were answered with {(code, message)!r}"
    kept = _stored(sqs, url)
    assert kept == expected, f"the refused policy changed the stored one to {kept!r}"

    at_cap = _document(queue_arn, [sessions[:50]])
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": at_cap})
    capped = _stored_once(ctx, sqs, url, {"Senders0": sorted(sessions[:50])})
    assert capped == {"Senders0": sorted(sessions[:50])}, (
        f"a single statement of exactly 50 principals was stored as {capped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
