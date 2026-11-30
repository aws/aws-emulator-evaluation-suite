"""stop-stream-encryption-leaves-earlier-records-encrypted-and-readable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-stream-encryption-leaves-earlier-records-encrypted-and-readable"
GROUP = "server-side-encryption"
SERVICES = ["kinesis"]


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


def _retire_key(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _await_active(kin, name: str, budget_s: float) -> dict:
    """Poll the stream summary until ACTIVE; returns the last summary read."""
    deadline = time.monotonic() + budget_s
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE" or time.monotonic() > deadline:
            return summary
        time.sleep(2)


def _put_until(kin, name: str, encryption: str | None, attempts: int = 10) -> list[dict]:
    """Write records until one is acknowledged with ``encryption`` (None: no EncryptionType).

    The service applies a change of encryption to new writes within seconds of turning ACTIVE;
    every acknowledgement is returned, the payload beside it.
    """
    acks: list[dict] = []
    for n in range(attempts):
        data = f"{encryption or 'plain'}-{n}".encode()
        ack = kin.put_record(StreamName=name, Data=data, PartitionKey="pk")
        assert ack["SequenceNumber"].isdigit(), (
            f"PutRecord acknowledged {data!r} with a sequence number that is not all digits"
        )
        acks.append({**ack, "Data": data})
        if ack.get("EncryptionType") == encryption:
            return acks
        time.sleep(1.5)
    return acks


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


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """After StopStreamEncryption new writes are acknowledged with no encryption, while records written
    under the key still read back as KMS-encrypted with their payload intact.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_StopStreamEncryption.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/server-side-encryption.html
    """
    kin = ctx.client("kinesis")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-behav-kin-ssestop-")

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId of {len(key_id)} characters, not the key-id form"
    )
    assert key_arn == f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        "CreateKey returned an Arn not of the form arn:aws:kms:<region>:<account>:key/<KeyId>"
    )
    # Registered before the stream, so it runs only after the stream is gone.
    ctx.on_cleanup(lambda kid=key_id: _retire_key(kms, kid))

    kin.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    shard_id = kin.describe_stream(StreamName=name)["StreamDescription"]["Shards"][0]["ShardId"]

    kin.start_stream_encryption(StreamName=name, EncryptionType="KMS", KeyId=key_arn)
    timeout_s = _budget_s(ctx, 180.0, 90.0)
    summary = _await_active(kin, name, budget_s=timeout_s)
    if summary["StreamStatus"] != "ACTIVE" and timeout_s < 180.0:
        raise TimeoutError(
            f"stream stuck at {summary['StreamStatus']!r}: the run budget ended first; not graded"
        )
    assert summary["StreamStatus"] == "ACTIVE", f"stream stuck at {summary['StreamStatus']!r}"
    assert summary["EncryptionType"] == "KMS" and summary["KeyId"] == key_arn, (
        f"after StartStreamEncryption the stream reports {summary['EncryptionType']!r} "
        f"with a key {'matching' if summary.get('KeyId') == key_arn else 'not matching'} its own"
    )
    encrypted = _put_until(kin, name, "KMS")
    assert encrypted[-1].get("EncryptionType") == "KMS", (
        f"no write was acknowledged as KMS-encrypted: {[a.get('EncryptionType') for a in encrypted]!r}"
    )

    kin.stop_stream_encryption(StreamName=name, EncryptionType="KMS", KeyId=key_arn)
    timeout_s = _budget_s(ctx, 180.0, 60.0)
    summary = _await_active(kin, name, budget_s=timeout_s)
    if summary["StreamStatus"] != "ACTIVE" and timeout_s < 180.0:
        raise TimeoutError(
            f"stream stuck at {summary['StreamStatus']!r}: the run budget ended first; not graded"
        )
    assert summary["StreamStatus"] == "ACTIVE", f"stream stuck at {summary['StreamStatus']!r}"
    assert summary["EncryptionType"] == "NONE", (
        f"after StopStreamEncryption the stream reports {summary['EncryptionType']!r}"
    )
    assert "KeyId" not in summary, "the stream still names a key after encryption stopped"
    plain = _put_until(kin, name, None)
    assert "EncryptionType" not in plain[-1], (
        f"every write still named an encryption: {[a.get('EncryptionType') for a in plain]!r}"
    )

    iterator = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    stored = {r["SequenceNumber"]: r for r in _drain(kin, iterator)}
    for ack in (encrypted[-1], plain[-1]):
        seq = ack["SequenceNumber"]
        assert seq in stored, f"acknowledged record {ack['Data']!r} was not read back"
        record = stored[seq]
        assert record["Data"] == ack["Data"], f"record read back as {record['Data']!r}"
        assert record.get("EncryptionType") == ack.get("EncryptionType"), (
            f"record {ack['Data']!r} written as {ack.get('EncryptionType')!r} "
            f"reads back as {record.get('EncryptionType')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
