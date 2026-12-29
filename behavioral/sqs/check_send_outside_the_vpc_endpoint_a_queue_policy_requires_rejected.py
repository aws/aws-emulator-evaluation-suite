"""send-outside-the-vpc-endpoint-a-queue-policy-requires-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-outside-the-vpc-endpoint-a-queue-policy-requires-rejected"
GROUP = "access-policy"
SERVICES = ["sqs"]

_TAGS = {"sim2real": CHECK}
_GONE = "AWS.SimpleQueueService.NonExistentQueue"
# An interface endpoint id that no request of this check travels through.
_ENDPOINT_ID = "vpce-0a1b2c3d4e5f60718"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _url_ok(ctx, url, name: str) -> str:
    """``url`` when it is the queue URL AWS documents for ``name`` in this account; raise otherwise."""
    assert isinstance(url, str) and re.fullmatch(
        rf"https?://[^/\s]+/{ctx.account}/{re.escape(name)}", url), (
        f"the queue URL for {name!r} has an unexpected form {url!r}")
    return url


def _arn_ok(ctx, arn, name: str) -> str:
    """``arn`` when it is the QueueArn of ``name`` in this run's Region and account; raise otherwise."""
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"the QueueArn for {name!r} has an unexpected form {arn!r}")
    return arn


def _id_ok(mid) -> str:
    """``mid`` when it is a MessageId: a non-empty token of at most 100 characters."""
    assert isinstance(mid, str) and re.fullmatch(r"[0-9A-Za-z-]{1,100}", mid), (
        f"unexpected MessageId {mid!r}")
    return mid


def _until(ctx, what: str, probe, cap_s: float = 90.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` when time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline, pause = time.monotonic() + cap, 1.0
    while True:
        out = probe()
        if out:
            return out
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {cap:.0f}s waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _drain(sqs, url) -> dict[str, str]:
    """MessageId -> Body of every message one bounded series of receives hands out, deleting each."""
    out: dict[str, str] = {}
    for _ in range(10):
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", [])
        if not msgs:
            break
        for m in msgs:
            out[m["MessageId"]] = m["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue policy that denies SendMessage unless aws:SourceVpce names one endpoint refuses a send
    over the public endpoint with an explicit-deny AccessDenied and enqueues nothing, while receives
    stay allowed; removing the statement lets the same send through.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-internetwork-traffic-privacy.html
    """
    sqs = ctx.client("sqs")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-behav-vpcesend-")
    url = sqs.create_queue(QueueName=name, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    _url_ok(ctx, url, name)
    arn = _arn_ok(ctx, sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"], name)

    before = _id_ok(sqs.send_message(QueueUrl=url, MessageBody=f"before-policy:{name}")["MessageId"])

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OnlyThroughTheEndpoint",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"StringNotEquals": {"aws:SourceVpce": _ENDPOINT_ID}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    accepted: set[str] = {before}
    refused: list[tuple[str, str, str]] = []

    def _send_refused():
        body = f"over-public-endpoint:{name}:{len(accepted) + len(refused)}"
        try:
            accepted.add(_id_ok(sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            refused.append((body, exc.response["Error"]["Code"], exc.response["Error"]["Message"]))
            return True
        return False  # the new policy has not reached every writer yet

    _until(ctx, "a send to be refused by the SourceVpce condition", _send_refused)
    refused_body, code, message = refused[0]
    want = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sqs:sendmessage on resource: {arn} "
        "with an explicit deny in a resource-based policy",
    )
    assert (code, message) == want, f"the refused send answered {(code, message)!r}, expected {want!r}"

    drained: dict[str, str] = {}
    _until(ctx, "every accepted send to be received",
           lambda: drained.update(_drain(sqs, url)) or accepted <= set(drained))
    assert refused_body not in drained.values(), (
        f"the refused send {refused_body!r} was delivered anyway: {sorted(drained.values())!r}"
    )

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": ""})
    after_body = f"after-policy:{name}"
    after: list[str] = []

    def _send_allowed():
        try:
            after.append(_id_ok(sqs.send_message(QueueUrl=url, MessageBody=after_body)["MessageId"]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return False  # the removed statement has not reached every writer yet
            raise
        return True

    _until(ctx, "the same send to be accepted once the statement is removed", _send_allowed)
    late: dict[str, str] = {}
    _until(ctx, "the send accepted after the policy removal to be received",
           lambda: late.update(_drain(sqs, url)) or after[0] in late)
    assert late[after[0]] == after_body, f"the accepted send came back as {late[after[0]]!r}"
    assert refused_body not in late.values(), (
        f"the refused send {refused_body!r} surfaced after the policy removal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
