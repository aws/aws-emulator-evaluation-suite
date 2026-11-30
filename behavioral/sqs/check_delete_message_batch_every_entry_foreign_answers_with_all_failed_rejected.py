"""delete-message-batch-every-entry-foreign-answers-with-all-failed-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-message-batch-every-entry-foreign-answers-with-all-failed-rejected"
GROUP = "partial-batch"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_queue(ctx, sqs, label: str) -> str:
    name = ctx.unique_name(f"sim2real-dmb-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE))
    return url


def _collect(ctx, sqs, url: str, bodies: set[str], hide_s: int) -> dict[str, str]:
    """Receive until every body in ``bodies`` has been seen; map body -> latest receipt handle."""
    seen: dict[str, str] = {}
    deadline = time.monotonic() + _budget_s(ctx, 90.0, 30)
    while not bodies <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"saw only {sorted(seen)!r} of {sorted(bodies)!r} on the queue")
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=hide_s
        ).get("Messages", [])
        for m in got:
            seen[m["Body"]] = m["ReceiptHandle"]
    return seen


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteMessageBatch whose every receipt handle belongs to another queue still answers,
    with Successful empty and each entry in Failed under its own Id naming its own handle,
    and deletes nothing; the same entries sent to their own queue then delete every message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessageBatch.html
    """
    sqs = ctx.client("sqs")
    home = _make_queue(ctx, sqs, "home")
    elsewhere = _make_queue(ctx, sqs, "else")

    bodies = {"ledger-entry-north", "ledger-entry-south", "ledger-entry-east"}
    for body in sorted(bodies):
        sqs.send_message(QueueUrl=home, MessageBody=body)
    handles = _collect(ctx, sqs, home, bodies, hide_s=3)

    ids = {"north": "ledger-entry-north", "south": "ledger-entry-south", "east": "ledger-entry-east"}
    entries = [{"Id": eid, "ReceiptHandle": handles[body]} for eid, body in ids.items()]
    resp = sqs.delete_message_batch(QueueUrl=elsewhere, Entries=entries)

    # AWS leaves Successful out of the answer when no entry succeeded.
    assert not resp.get("Successful", []), (
        f"no entry names a message of the addressed queue, yet Successful is {resp['Successful']!r}"
    )
    failed = {f["Id"]: f for f in resp["Failed"]}
    assert set(failed) == set(ids), f"Failed Ids {sorted(failed)!r}, expected {sorted(ids)!r}"
    assert len(resp["Failed"]) == len(entries), f"Failed has {len(resp['Failed'])} rows for 3 entries"
    for eid, body in ids.items():
        row = failed[eid]
        got = (row["Code"], row.get("Message"), row["SenderFault"])
        want = (
            "ReceiptHandleIsInvalid",
            f'The receipt handle "{handles[body]}" is not valid for this queue.',
            True,
        )
        assert got == want, f"entry {eid!r}: Failed row {got!r}, expected {want!r}"

    # Every message survives the refused batch: each comes back once its visibility lapses.
    fresh = _collect(ctx, sqs, home, bodies, hide_s=60)
    assert set(fresh) == bodies, f"after the refused batch the queue held {sorted(fresh)!r}"

    control = sqs.delete_message_batch(
        QueueUrl=home,
        Entries=[{"Id": eid, "ReceiptHandle": fresh[body]} for eid, body in ids.items()],
    )
    # AWS leaves Failed out of the answer when every entry succeeded.
    assert not control.get("Failed", []), f"deleting from the owning queue failed: {control['Failed']!r}"
    ok = {s["Id"] for s in control["Successful"]}
    assert ok == set(ids), f"the owning queue deleted Ids {sorted(ok)!r}, expected {sorted(ids)!r}"

    attrs = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + _budget_s(ctx, 90.0, 20)
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=home, AttributeNames=attrs)["Attributes"]
        if all(counts[a] == "0" for a in attrs):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue never emptied after the control delete: {counts!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
