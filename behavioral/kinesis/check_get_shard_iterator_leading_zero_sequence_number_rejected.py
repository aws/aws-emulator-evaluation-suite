"""get-shard-iterator-leading-zero-sequence-number-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-leading-zero-sequence-number-rejected"
GROUP = "shard-iterators"
SERVICES = ["kinesis"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected GetShardIterator to be refused, but it answered {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    # Bounded inside the suite's cleanup budget.
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _first_put(kin, name: str, data: bytes, attempts: int = 8) -> dict:
    """PutRecord, retried while a just-created stream is not yet visible to writes."""
    for n in range(attempts):
        try:
            return kin.put_record(StreamName=name, Data=data, PartitionKey="pk")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or n == attempts - 1:
                raise
            time.sleep(min(2.0, 0.25 * 2**n))
    raise AssertionError("unreachable")


def _drain(kin, iterator: str, max_reads: int = 10) -> list[dict]:
    """Follow ``iterator`` to the end of the shard's data: an empty batch with nothing behind."""
    records: list[dict] = []
    for _ in range(max_reads):
        page = kin.get_records(ShardIterator=iterator, Limit=100)
        records.extend(page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            break
        iterator = page["NextShardIterator"]
    return records


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetShardIterator refuses an AT_SEQUENCE_NUMBER start written with a leading zero,
    while the same number without it reads the shard from exactly that record on.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetShardIterator.html
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kin-itpat-")

    kin.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    shards = kin.describe_stream(StreamName=name)["StreamDescription"]["Shards"]
    assert len(shards) == 1, f"a one-shard stream described {len(shards)} shards"
    shard_id = shards[0]["ShardId"]

    payloads = [b"record-one", b"record-two", b"record-three"]
    sequences = [_first_put(kin, name, payloads[0])["SequenceNumber"]]
    sequences += [
        kin.put_record(StreamName=name, Data=p, PartitionKey="pk")["SequenceNumber"]
        for p in payloads[1:]
    ]
    middle = sequences[1]
    assert middle.isdigit() and not middle.startswith("0"), f"PutRecord returned {middle!r}"

    padded = "0" + middle
    code, message = _refusal(
        lambda: kin.get_shard_iterator(
            StreamName=name,
            ShardId=shard_id,
            ShardIteratorType="AT_SEQUENCE_NUMBER",
            StartingSequenceNumber=padded,
        )
    )
    assert code == "ValidationException", f"a leading-zero sequence number gave {code!r}: {message!r}"
    head = "1 validation error detected: Value '"
    tail = (
        "' at 'startingSequenceNumber' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: ^(0|([1-9]\\d{0,128}))$"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"refusal message was {message!r}, expected {head!r}<value>{tail!r}"
    )
    echoed = message[len(head) : -len(tail)]
    assert echoed.startswith("0") and echoed.isdigit() and len(echoed) == len(padded), (
        f"the refusal echoed a value of {len(echoed)} characters, not the zero-padded number sent"
    )

    iterator = kin.get_shard_iterator(
        StreamName=name,
        ShardId=shard_id,
        ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=middle,
    )["ShardIterator"]
    read = _drain(kin, iterator)
    got = [(r["SequenceNumber"], r["Data"]) for r in read]
    want = list(zip(sequences[1:], payloads[1:]))
    assert got == want, f"reading from the legal sequence number returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
