"""fifo-group-id-non-ascii-letter-or-symbol-rejected."""
from __future__ import annotations

import re
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-group-id-non-ascii-letter-or-symbol-rejected"
GROUP = "fifo-groups"
SERVICES = ["sqs"]

_PUNCTUATION = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
_REASON = "MessageGroupId can only include alphanumeric and punctuation characters. 1 to 128 in length."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the send to be refused, but it succeeded: {result!r}")


def _receive_bodies(sqs, url: str) -> dict[str, str]:
    """Body -> surfaced MessageGroupId for one receive of up to ten messages, each deleted."""
    got: dict[str, str] = {}
    page = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, VisibilityTimeout=60,
        MessageSystemAttributeNames=["MessageGroupId"],
    )
    for m in page.get("Messages", []):
        got[m["Body"]] = m.get("Attributes", {}).get("MessageGroupId")
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO MessageGroupId allows only ASCII letters, digits and the listed punctuation: a Unicode
    letter or a non-ASCII symbol is refused with the documented reason and enqueues nothing,
    while ASCII ids around the same position are accepted and surface verbatim."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-grpchars-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    url_form = rf"https?://sqs\.{re.escape(ctx.region)}\.[^/]+/{re.escape(ctx.account)}/{re.escape(name)}"
    assert re.fullmatch(url_form, url), f"CreateQueue QueueUrl {url!r} does not have the form {url_form!r}"

    accepted = {
        "every-allowed-class": string.ascii_letters + string.digits + _PUNCTUATION,
        "ascii-letter-neighbour": "tenant-e-a",
        "ascii-symbol-neighbour": "tenant-#-a",
    }
    for body, group in accepted.items():
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=group)
        except ClientError as exc:
            raise AssertionError(
                f"{body}: MessageGroupId {group!r} uses only documented characters and must be "
                f"accepted, got {exc.response['Error']!r}"
            ) from exc

    refused = {"refused-unicode-letter": "tenant-é-a", "refused-pound-sign": "tenant-£-a"}
    for body, group in refused.items():
        assert group.isprintable() and not group.isascii(), f"{group!r} is not a printable non-ASCII id"
        got = _refusal(
            lambda b=body, g=group: sqs.send_message(QueueUrl=url, MessageBody=b, MessageGroupId=g)
        )
        want = (
            "InvalidParameterValue",
            f"Value {group} for parameter MessageGroupId is invalid. Reason: {_REASON}",
        )
        assert got == want, f"{body}: MessageGroupId {group!r} gave {got!r}, expected {want!r}"

    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 30.0))
    seen: dict[str, str] = {}
    started = time.monotonic()
    while not set(accepted) <= set(seen):
        if time.monotonic() - started > budget:
            raise AssertionError(f"received {sorted(seen)!r} in {budget:.0f}s, expected {sorted(accepted)!r}")
        seen.update(_receive_bodies(sqs, url))
    latency = time.monotonic() - started
    # Hold absence of the refused sends over a window derived from the accepted sends' arrival.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.update(_receive_bodies(sqs, url))
    leaked = sorted(set(refused) & set(seen))
    assert leaked == [], f"refused sends were enqueued: {leaked!r}"
    assert {b: seen[b] for b in accepted} == accepted, (
        f"surfaced MessageGroupId values {seen!r} differ from those sent {accepted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
