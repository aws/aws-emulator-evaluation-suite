"""delete-key-pair-by-id-is-idempotent-and-frees-the-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-pair-by-id-is-idempotent-and-frees-the-name"
GROUP = "keypair"
SERVICES = ["ec2"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create(ec2, name):
    key_pair_id = ec2.create_key_pair(
        KeyName=name, KeyType="ed25519",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", key_pair_id or ""), (
        f"CreateKeyPair returned a KeyPairId of {len(key_pair_id or '')} characters, not key- and 17 hex digits"
    )
    return key_pair_id


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteKeyPair by KeyPairId answers true naming that id; repeating it for the deleted id answers
    true again without an id while DescribeKeyPairs refuses the id, and the name takes a new pair.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kpdelid-")
    first_id = _create(ec2, name)
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyPairId=first_id), "InvalidKeyPair.NotFound"))

    deleted = ec2.delete_key_pair(KeyPairId=first_id)
    assert deleted.get("Return") is True, f"deleting by id answered Return {deleted.get('Return')!r}"
    assert deleted.get("KeyPairId") == first_id, (
        f"deleting by id answered with KeyPairId "
        f"{'absent' if 'KeyPairId' not in deleted else 'different from the deleted one'}"
    )

    gone = ("InvalidKeyPair.NotFound", f"The keyPairId '{first_id}' does not exist")
    deadline = time.monotonic() + 60
    while True:
        try:
            ec2.describe_key_pairs(KeyPairIds=[first_id])
        except ClientError as exc:
            read = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > deadline:
            raise AssertionError("the key pair deleted by id still resolves by id after 60s")
        time.sleep(2)
    assert read == gone, f"reading the deleted id gave {read!r}, expected {gone!r}"

    second_id = _create(ec2, name)
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyPairId=second_id), "InvalidKeyPair.NotFound"))
    assert second_id != first_id, "the name re-created after the delete reused the deleted key pair id"
    deadline = time.monotonic() + 60
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    ids = [p["KeyPairId"] for p in pairs]
    assert ids == [second_id], (
        f"the name resolves to {len(ids)} pair(s); matches new id: {second_id in ids}, "
        f"matches deleted id: {first_id in ids}"
    )
    # A delete of an id that no longer exists is a no-op success, not a refusal, and it leaves
    # the pair now holding the same name in place.
    again = ec2.delete_key_pair(KeyPairId=first_id)
    assert again.get("Return") is True, f"repeating the delete by id answered Return {again.get('Return')!r}"
    assert "KeyPairId" not in again, "repeating the delete by id still named a deleted key pair id"

    survivor = ec2.describe_key_pairs(KeyPairIds=[second_id])["KeyPairs"]
    assert [p["KeyName"] for p in survivor] == [name], (
        f"the new pair reads back under {[p['KeyName'] for p in survivor]!r}, expected [{name!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
