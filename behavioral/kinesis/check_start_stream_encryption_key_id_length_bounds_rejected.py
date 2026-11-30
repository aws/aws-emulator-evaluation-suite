"""start-stream-encryption-key-id-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-stream-encryption-key-id-length-bounds-rejected"
GROUP = "encryption"
SERVICES = ["kinesis"]


def _refusal(call):
    """The (code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {out!r}")


def _key_retirer(kms, key_id):
    """Schedule the key's deletion at the shortest window; a key already gone is left alone."""

    def retire() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFoundException":
                raise

    return retire


def _stream_remover(kinesis, name):
    """Delete stream ``name`` and wait until it is gone; only not-found counts as already gone."""

    def remove() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
        )

    return remove


def _settled(kinesis, name):
    """The stream summary once the stream is ACTIVE again after an encryption change."""
    for _ in range(25):
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        time.sleep(2)
    raise AssertionError(f"the stream stayed {summary['StreamStatus']!r} after StartStreamEncryption")


def _read_one(kinesis, name, shard_id, sequence):
    """The record stored at ``sequence``, read through an AT_SEQUENCE_NUMBER iterator."""
    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=sequence,
    )["ShardIterator"]
    for _ in range(10):
        batch = kinesis.get_records(ShardIterator=iterator, Limit=1)
        if batch["Records"]:
            return batch["Records"][0]
        iterator = batch["NextShardIterator"]
        time.sleep(1)
    raise AssertionError("a record PutRecord acknowledged was not readable at its sequence number")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """StartStreamEncryption refuses a KeyId longer than 2048 characters or empty and leaves the
    stream unencrypted; the check's own key ARN then encrypts the records written afterwards.
    """
    kinesis = ctx.client("kinesis")
    # The SDK checks minimum lengths itself; the empty KeyId has to reach the service to be graded.
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real stream encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered before the stream, so it runs only after the stream's delete has finished.
    ctx.on_cleanup(_key_retirer(kms, key_arn))

    name = ctx.unique_name("sim2real-sse-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_stream_remover(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    too_long = "k" * 2049
    got = _refusal(lambda: kinesis.start_stream_encryption(
        StreamName=name, EncryptionType="KMS", KeyId=too_long
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'keyId' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    )
    assert got == want, f"a 2049-character KeyId gave {got!r}, expected {want!r}"

    got = _refusal(lambda: raw.start_stream_encryption(
        StreamName=name, EncryptionType="KMS", KeyId=""
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '' at 'keyId' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty KeyId gave {got!r}, expected {want!r}"

    unchanged = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert (unchanged["StreamStatus"], unchanged.get("EncryptionType")) == ("ACTIVE", "NONE"), (
        "after the refused calls the stream was "
        f"{(unchanged['StreamStatus'], unchanged.get('EncryptionType'))!r}, expected ACTIVE/NONE"
    )

    kinesis.start_stream_encryption(StreamName=name, EncryptionType="KMS", KeyId=key_arn)
    summary = _settled(kinesis, name)
    assert (summary.get("EncryptionType"), summary.get("KeyId")) == ("KMS", key_arn), (
        f"after encrypting, the stream reported {summary.get('EncryptionType')!r} and a "
        f"{'matching' if summary.get('KeyId') == key_arn else 'different'} KeyId"
    )

    # Encryption takes effect shortly after the stream is ACTIVE again, so a record written in
    # that window may still be stored in plaintext; write fresh records until one is sealed.
    seen: list = []
    for attempt in range(8):
        payload = f"sealed-{attempt}".encode()
        put = kinesis.put_record(StreamName=name, Data=payload, PartitionKey="p")
        back = _read_one(kinesis, name, put["ShardId"], put["SequenceNumber"])
        seen.append((back["Data"], back.get("EncryptionType")))
        if back.get("EncryptionType") == "KMS":
            break
        time.sleep(min(2 ** attempt, 8))
    assert seen[-1] == (payload, "KMS"), (
        f"records written after encryption started came back as {seen!r}, never KMS-encrypted"
    )
    assert put.get("EncryptionType") == "KMS", (
        f"PutRecord reported EncryptionType {put.get('EncryptionType')!r} for the sealed record"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
