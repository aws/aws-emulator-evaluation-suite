"""trace-id-request-header-becomes-aws-trace-header-attribute."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-id-request-header-becomes-aws-trace-header-attribute"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_HEADER = "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1"
_ATTRIBUTE = "Root=1-6a1b2c3d-0123456789abcdef01234567;Parent=0f1e2d3c4b5a6978;Sampled=0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _header_switch(client) -> dict:
    """Add the X-Amzn-Trace-Id request header to SendMessage(Batch) calls while ``on`` is set."""
    state = {"on": False}

    def add(request, **_):
        if state["on"]:
            request.headers["X-Amzn-Trace-Id"] = _HEADER

    for operation in ("SendMessage", "SendMessageBatch"):
        client.meta.events.register(f"before-sign.sqs.{operation}", add)
    return state


def _drain(ctx, sqs, url: str, bodies: set[str]) -> dict[str, dict]:
    """Receive (with every system attribute) and delete until each body in ``bodies`` arrived."""
    seen: dict[str, dict] = {}
    deadline = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 900.0) - 30.0))
    while not bodies <= set(seen):
        assert time.monotonic() < deadline, f"received {sorted(seen)!r}, still missing {sorted(bodies - set(seen))!r}"
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        for m in msgs:
            seen[m["Body"]] = m.get("Attributes", {})
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An X-Amzn-Trace-Id request header on SendMessage and SendMessageBatch is stored as every
    message's AWSTraceHeader; an explicit AWSTraceHeader system attribute overrides the header,
    and a send with neither carries none.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-services-sqs.html
    """
    sqs = ctx.client("sqs")
    header = _header_switch(sqs)

    name = ctx.unique_name("sim2real-behav-trace-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "sqs-trace-header"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert url.endswith(f"/{name}"), f"CreateQueue returned QueueUrl {url!r} for queue {name!r}"

    header["on"] = True
    single = sqs.send_message(QueueUrl=url, MessageBody="header-only")
    assert "MD5OfMessageSystemAttributes" not in single, (
        f"a header-only send returned MD5OfMessageSystemAttributes {single.get('MD5OfMessageSystemAttributes')!r}")

    batch = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "a", "MessageBody": "batch-a"},
        {"Id": "b", "MessageBody": "batch-b"},
    ])
    assert batch.get("Failed", []) == [], f"SendMessageBatch failed entries {batch.get('Failed')!r}"
    assert sorted(e["Id"] for e in batch.get("Successful", [])) == ["a", "b"], (
        f"SendMessageBatch succeeded for {batch.get('Successful')!r}")

    both = sqs.send_message(
        QueueUrl=url, MessageBody="header-and-attribute",
        MessageSystemAttributes={"AWSTraceHeader": {"DataType": "String", "StringValue": _ATTRIBUTE}},
    )
    assert "MD5OfMessageSystemAttributes" in both, (
        f"a send with an AWSTraceHeader attribute returned no MD5OfMessageSystemAttributes: {both!r}")

    header["on"] = False
    sqs.send_message(QueueUrl=url, MessageBody="untraced")

    seen = _drain(ctx, sqs, url, {"header-only", "batch-a", "batch-b", "header-and-attribute", "untraced"})
    for body in ("header-only", "batch-a", "batch-b"):
        got = seen[body].get("AWSTraceHeader")
        assert got == _HEADER, f"{body!r} arrived with AWSTraceHeader {got!r}, expected the request header"
    got = seen["header-and-attribute"].get("AWSTraceHeader")
    assert got == _ATTRIBUTE, f"with header and attribute both set, AWSTraceHeader was {got!r}"
    assert "AWSTraceHeader" not in seen["untraced"], (
        f"a send with no trace header arrived with AWSTraceHeader {seen['untraced'].get('AWSTraceHeader')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
