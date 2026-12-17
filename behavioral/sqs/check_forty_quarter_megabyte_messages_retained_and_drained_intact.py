"""forty-quarter-megabyte-messages-retained-and-drained-intact."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forty-quarter-megabyte-messages-retained-and-drained-intact"
GROUP = "message-volume"
SERVICES = ["sqs"]

_SIZE = 256_000
_SINGLE = 20
_BATCHES = 10
_PER_BATCH = 2
_TOTAL = _SINGLE + _BATCHES * _PER_BATCH
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _body(i: int) -> str:
    """A distinct ASCII body of exactly ``_SIZE`` bytes for message ``i``."""
    head = f"payload-{i:02d}:"
    fill = "abcdefghijklmnopqrstuvwxyz0123456789"[i % 36]
    return head + fill * (_SIZE - len(head))


def _md5(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _visible_count(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]), int(attrs["ApproximateNumberOfMessagesNotVisible"])


def _poll_counts(ctx, sqs, url: str, want: tuple[int, int], budget_s: float) -> tuple[int, int]:
    """Read the approximate counts until they equal ``want``; raise with the last read on timeout."""
    deadline = time.monotonic() + max(10.0, min(budget_s, (ctx.time_left() or 900.0) - 30.0))
    while True:
        got = _visible_count(sqs, url)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"approximate (visible, in-flight) counts stayed {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A standard queue accepts and retains forty 256,000-byte messages (about 10 MB) with no
    refusal, counts all forty as available, and hands every body back byte-for-byte on receive.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-bulk-")
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"VisibilityTimeout": "300"},
        tags={"sim2real": "sqs-bulk-retention"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert url.endswith(f"/{name}"), f"CreateQueue returned QueueUrl {url!r} for queue {name!r}"

    bodies = {i: _body(i) for i in range(_TOTAL)}
    assert all(len(b.encode("utf-8")) == _SIZE for b in bodies.values())
    expected_md5 = {i: _md5(b) for i, b in bodies.items()}

    sent_ids: dict[str, int] = {}
    for i in range(_SINGLE):
        out = sqs.send_message(QueueUrl=url, MessageBody=bodies[i])
        assert _UUID.match(out.get("MessageId", "")), f"SendMessage {i} MessageId {out.get('MessageId')!r}"
        assert out.get("MD5OfMessageBody") == expected_md5[i], (
            f"SendMessage {i} MD5OfMessageBody {out.get('MD5OfMessageBody')!r}, "
            f"expected {expected_md5[i]!r}")
        sent_ids[out["MessageId"]] = i

    for b in range(_BATCHES):
        first = _SINGLE + b * _PER_BATCH
        entries = [{"Id": f"m{j}", "MessageBody": bodies[j]} for j in range(first, first + _PER_BATCH)]
        out = sqs.send_message_batch(QueueUrl=url, Entries=entries)
        assert out.get("Failed", []) == [], f"SendMessageBatch {b} had failed entries {out.get('Failed')!r}"
        ok = {e["Id"]: e for e in out.get("Successful", [])}
        assert sorted(ok) == sorted(e["Id"] for e in entries), (
            f"SendMessageBatch {b} succeeded for {sorted(ok)!r}")
        for j in range(first, first + _PER_BATCH):
            entry = ok[f"m{j}"]
            assert _UUID.match(entry["MessageId"]), f"batch entry m{j} MessageId {entry['MessageId']!r}"
            assert entry["MD5OfMessageBody"] == expected_md5[j], (
                f"batch entry m{j} MD5OfMessageBody {entry['MD5OfMessageBody']!r}")
            sent_ids[entry["MessageId"]] = j

    assert len(sent_ids) == _TOTAL, f"{len(sent_ids)} distinct MessageIds for {_TOTAL} sends"
    _poll_counts(ctx, sqs, url, (_TOTAL, 0), 120.0)

    received: dict[int, str] = {}
    deadline = time.monotonic() + max(30.0, min(240.0, (ctx.time_left() or 900.0) - 60.0))
    while len(received) < _TOTAL:
        assert time.monotonic() < deadline, (
            f"drained {len(received)} of {_TOTAL} messages; missing {sorted(set(bodies) - set(received))!r}")
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
        handles = []
        for k, m in enumerate(msgs):
            idx = sent_ids.get(m["MessageId"])
            assert idx is not None, f"received a MessageId no send returned: {m['MessageId']!r}"
            assert m["MD5OfBody"] == expected_md5[idx], f"message {idx} MD5OfBody {m['MD5OfBody']!r}"
            assert m["Body"] == bodies[idx], (
                f"message {idx} body differs: {len(m['Body'])} bytes starting {m['Body'][:24]!r}")
            received[idx] = m["MessageId"]
            handles.append({"Id": f"d{k}", "ReceiptHandle": m["ReceiptHandle"]})
        if handles:
            out = sqs.delete_message_batch(QueueUrl=url, Entries=handles)
            assert out.get("Failed", []) == [], f"DeleteMessageBatch failed entries {out.get('Failed')!r}"

    assert sorted(received) == list(range(_TOTAL)), f"drained indexes {sorted(received)!r}"
    _poll_counts(ctx, sqs, url, (0, 0), 120.0)
    left = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    assert left == [], f"{len(left)} message(s) still received after every message was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
