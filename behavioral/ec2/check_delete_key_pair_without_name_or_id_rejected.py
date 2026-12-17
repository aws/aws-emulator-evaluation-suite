"""delete-key-pair-without-name-or-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-pair-without-name-or-id-rejected"
GROUP = "key-pairs"
SERVICES = ["ec2"]

_NO_IDENTIFIER_MESSAGE = "KeyName or KeyPairId must be provided"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _gone(call):
    """Re-raises everything but InvalidKeyPair.NotFound, so a teardown failure surfaces."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteKeyPair naming neither KeyName nor KeyPairId is refused with MissingParameter and
    removes nothing; the same key pair then deletes by its KeyPairId and stops being described.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kpnoid-")
    made = ec2.create_key_pair(
        KeyName=name,
        KeyType="ed25519",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    pair_id = made["KeyPairId"]
    ctx.on_cleanup(lambda pid=pair_id: _gone(lambda: ec2.delete_key_pair(KeyPairId=pid)))
    assert pair_id.startswith("key-"), f"CreateKeyPair returned a KeyPairId shaped {pair_id[:4]!r}"

    got = _refusal(lambda: ec2.delete_key_pair())
    assert got == ("MissingParameter", _NO_IDENTIFIER_MESSAGE), (
        f"DeleteKeyPair with no KeyName or KeyPairId answered {got!r}"
    )

    still = ec2.describe_key_pairs(KeyPairIds=[pair_id])["KeyPairs"]
    assert [(k["KeyName"], k["KeyPairId"]) for k in still] == [(name, pair_id)], (
        f"after the refused delete the key pair read back as {still!r}"
    )

    done = ec2.delete_key_pair(KeyPairId=pair_id)
    assert done.get("Return") is True, f"DeleteKeyPair by KeyPairId returned {done!r}"
    assert done.get("KeyPairId") == pair_id, (
        f"DeleteKeyPair by KeyPairId echoed an id shaped {str(done.get('KeyPairId'))[:4]!r}"
    )

    after = _refusal(lambda: ec2.describe_key_pairs(KeyPairIds=[pair_id]))
    assert after == ("InvalidKeyPair.NotFound", f"The keyPairId '{pair_id}' does not exist"), (
        f"describing the deleted key pair by id answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
