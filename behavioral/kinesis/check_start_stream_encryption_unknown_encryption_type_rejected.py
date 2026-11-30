"""start-stream-encryption-unknown-encryption-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-stream-encryption-unknown-encryption-type-rejected"
GROUP = "encryption"
SERVICES = ["kinesis"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _retire_key(kms, key_id):
    """Schedule the key for deletion after the shortest allowed waiting period."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_stream(kin, name):
    """Delete the stream and wait until it is gone, so no key is retired under it."""
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _summary(kin, name):
    return kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]


def _write(kin, name, data):
    """PutRecord, retried while a just-activated stream is not yet known to the data plane."""
    for attempt in range(8):
        try:
            return kin.put_record(StreamName=name, Data=data, PartitionKey="pk")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable: the write loop always returns or raises")


def _read_shard(kin, name, shard_id, want):
    """Follow the shard from TRIM_HORIZON until every payload in ``want`` has been read."""
    it = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    got = []
    for _ in range(30):
        page = kin.get_records(ShardIterator=it, Limit=100)
        got.extend(r["Data"] for r in page["Records"])
        if set(want) <= set(got):
            return got
        it = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"read {got!r} from the shard, never all of {want!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartStreamEncryption refuses an EncryptionType outside KMS and NONE, case included, and leaves
    the stream unencrypted and serving; the same call with KMS then encrypts it and records still read.
    """
    kin = ctx.client("kinesis")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-sse-enum-")

    key_arn = kms.create_key(
        Description=f"sim2real-{CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_arn))

    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_stream(kin, name))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    shard_id = _write(kin, name, b"before-attempt")["ShardId"]

    for bad in ("AES", "kms"):
        got = _refusal(lambda bad=bad: kin.start_stream_encryption(
            StreamName=name, EncryptionType=bad, KeyId=key_arn))
        assert got == (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'encryptionType' failed to satisfy "
            "constraint: Member must satisfy enum value set: [KMS, NONE]",
        ), f"EncryptionType {bad!r} was answered with {got!r}"

    held = _summary(kin, name)
    assert (held["StreamStatus"], held["EncryptionType"]) == ("ACTIVE", "NONE"), (
        f"after the refusals the stream reads {held['StreamStatus']!r}/{held['EncryptionType']!r}, "
        "expected ACTIVE and unencrypted"
    )
    assert "KeyId" not in held, f"a refused call left KeyId {held.get('KeyId')!r} on the stream"

    kin.start_stream_encryption(StreamName=name, EncryptionType="KMS", KeyId=key_arn)
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    done = _summary(kin, name)
    assert (done["EncryptionType"], done.get("KeyId")) == ("KMS", key_arn), (
        f"after KMS the stream reads {done['EncryptionType']!r} with key "
        f"{'the created key' if done.get('KeyId') == key_arn else repr(done.get('KeyId'))}"
    )

    after = _write(kin, name, b"after-encryption")
    assert after.get("EncryptionType") == "KMS", (
        f"a write to the encrypted stream reported EncryptionType {after.get('EncryptionType')!r}"
    )
    got = _read_shard(kin, name, shard_id, [b"before-attempt", b"after-encryption"])
    assert got[:2] == [b"before-attempt", b"after-encryption"], (
        f"the shard returned {got!r}, expected both payloads in write order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
