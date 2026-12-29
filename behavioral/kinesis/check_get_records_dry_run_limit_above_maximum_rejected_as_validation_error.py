"""get-records-dry-run-limit-above-maximum-rejected-as-validation-error."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-dry-run-limit-above-maximum-rejected-as-validation-error"
GROUP = "dry-run"
SERVICES = ["kinesis"]

_SEQUENCE = re.compile(r"(0|[1-9][0-9]{0,128})")
_SHARD = re.compile(r"shardId-[0-9]{12}")
_PAYLOAD = b"dry-run-limit-probe"
_MAX_LIMIT = 10000


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _wait_active(kinesis, name: str, budget_s: float) -> None:
    """Poll DescribeStreamSummary until the stream is ACTIVE; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        time.sleep(2.0)
    raise AssertionError(f"stream {name} never reached ACTIVE; last status {status!r}")


def _pace() -> None:
    """Dry-run calls share a limit of one per second per stream."""
    time.sleep(1.2)  # fixed-wait: spaces calls under the documented dry-run rate, not an effect


def _first_put(kinesis, name: str, data: bytes, key: str) -> dict:
    """PutRecord, retried only while a just-ACTIVE stream is not yet visible to the data plane."""
    for attempt in range(10):
        try:
            return kinesis.put_record(StreamName=name, Data=data, PartitionKey=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("the PutRecord retry loop ended without an answer")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A dry-run GetRecords validates its input first: Limit above 10000 is refused with the same
    ValidationException as the real read, Limit 10000 with DryRunOperationException, and the
    iterator stays unspent, so the real read then returns the record.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/kds-dryrun-validation.html
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kds-dryrun-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: kinesis.delete_stream(StreamName=n, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    _wait_active(kinesis, name, max(30.0, min(240.0, left - 60.0)))

    put = _first_put(kinesis, name, _PAYLOAD, "limit")
    seq, shard_id = put["SequenceNumber"], put["ShardId"]
    assert _SEQUENCE.fullmatch(seq), f"PutRecord SequenceNumber {seq!r} is malformed"
    assert _SHARD.fullmatch(shard_id), f"PutRecord ShardId {shard_id!r} is malformed"

    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    assert isinstance(iterator, str) and 1 <= len(iterator) <= 512, f"bad iterator {iterator!r}"

    # Positive control: the legal neighbour passes validation and stops at the dry-run verdict.
    control = _refusal(
        lambda: kinesis.get_records(ShardIterator=iterator, Limit=_MAX_LIMIT, DryRun=True)
    )
    expected_control = (
        "DryRunOperationException",
        "DryRunOperation validation succeeded while calling GetRecords operation.: "
        "Request would have succeeded, but DryRun flag is set.",
    )
    assert control == expected_control, (
        f"dry-run GetRecords with Limit {_MAX_LIMIT} returned {control!r}; "
        f"expected {expected_control!r}"
    )

    _pace()
    over = _refusal(
        lambda: kinesis.get_records(ShardIterator=iterator, Limit=_MAX_LIMIT + 1, DryRun=True)
    )
    expected_over = (
        "ValidationException",
        f"1 validation error detected: Value '{_MAX_LIMIT + 1}' at 'limit' failed to satisfy "
        f"constraint: Member must have value less than or equal to {_MAX_LIMIT}",
    )
    assert over == expected_over, (
        f"dry-run GetRecords with Limit {_MAX_LIMIT + 1} returned {over!r}; "
        f"expected {expected_over!r}"
    )

    real_over = _refusal(lambda: kinesis.get_records(ShardIterator=iterator, Limit=_MAX_LIMIT + 1))
    assert real_over == expected_over, (
        f"GetRecords with Limit {_MAX_LIMIT + 1} and no DryRun returned {real_over!r}; "
        f"the dry run must report the same refusal {expected_over!r}"
    )

    # The refused calls read nothing and left the iterator usable at the record.
    page = kinesis.get_records(ShardIterator=iterator, Limit=_MAX_LIMIT)
    got = [(r["SequenceNumber"], r["Data"]) for r in page["Records"]]
    assert got[:1] == [(seq, _PAYLOAD)], (
        f"the iterator after the refused reads returned {got!r}; expected the record written first"
    )
    assert all(data == _PAYLOAD for _, data in got), (
        f"the shard holds records nobody wrote: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
