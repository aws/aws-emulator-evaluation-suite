"""delete-key-pair-malformed-key-pair-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-pair-malformed-key-pair-id-rejected"
GROUP = "key-pairs"
SERVICES = ["ec2"]

_INVALID = "Value for parameter keyPairId is invalid."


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
    """DeleteKeyPair refuses a KeyPairId with the wrong prefix or a non-hex character as
    InvalidParameterValue and deletes nothing; the well-formed id of the same pair then deletes it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kpbad-")
    pair_id = ec2.create_key_pair(
        KeyName=name,
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["KeyPairId"]
    ctx.on_cleanup(lambda pid=pair_id: _gone(lambda: ec2.delete_key_pair(KeyPairId=pid)))

    assert pair_id.startswith("key-"), f"CreateKeyPair returned a KeyPairId shaped {pair_id[:4]!r}"

    wrong_prefix = "kp-" + pair_id[len("key-"):]
    got = _refusal(lambda: ec2.delete_key_pair(KeyPairId=wrong_prefix))
    assert got == ("InvalidParameterValue", _INVALID), (
        f"DeleteKeyPair with a 'kp-' prefixed id answered {got!r}"
    )

    bad_char = pair_id[:-1] + "z"
    got = _refusal(lambda: ec2.delete_key_pair(KeyPairId=bad_char))
    assert got == ("InvalidParameterValue", f"{_INVALID} The id '{bad_char}' is not valid"), (
        f"DeleteKeyPair with a non-hex character in the id answered {got!r}"
    )

    still = ec2.describe_key_pairs(KeyPairIds=[pair_id])["KeyPairs"]
    assert [(k["KeyName"], k["KeyPairId"]) for k in still] == [(name, pair_id)], (
        f"after the refused deletes the key pair read back as {still!r}"
    )

    done = ec2.delete_key_pair(KeyPairId=pair_id)
    assert done.get("Return") is True and done.get("KeyPairId") == pair_id, (
        f"DeleteKeyPair with the well-formed id returned Return={done.get('Return')!r}, "
        f"id matches={done.get('KeyPairId') == pair_id!r}"
    )
    after = _refusal(lambda: ec2.describe_key_pairs(KeyPairIds=[pair_id]))
    assert after == ("InvalidKeyPair.NotFound", f"The keyPairId '{pair_id}' does not exist"), (
        f"describing the deleted key pair by id answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
