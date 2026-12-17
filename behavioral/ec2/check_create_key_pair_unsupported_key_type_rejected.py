"""create-key-pair-unsupported-key-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-pair-unsupported-key-type-rejected"
GROUP = "key-material"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _visible(ec2, name: str, budget_s: float = 60.0) -> dict:
    """DescribeKeyPairs for ``name``, polled until the pair propagates."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pairs = ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise
            pairs = []
        if pairs:
            return pairs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair {name!r} never became visible to DescribeKeyPairs")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKeyPair refuses a KeyType outside rsa and ed25519 and creates nothing under the name,
    which an ed25519 create then takes.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kp-type-")
    tag_spec = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    ctx.on_cleanup(_teardown(lambda n=name: ec2.delete_key_pair(KeyName=n),
                             "InvalidKeyPair.NotFound"))

    code, msg = _refusal(lambda: ec2.create_key_pair(
        KeyName=name, KeyType="ecdsa", TagSpecifications=tag_spec))
    assert code == "InvalidParameterValue", f"an ecdsa KeyType was refused with code {code!r}"
    want_msg = ("1 validation error detected: Value 'ecdsa' at 'keyType' failed to satisfy "
                "constraint: Member must satisfy enum value set: [rsa, ed25519]")
    assert msg == want_msg, f"an ecdsa KeyType was refused with {msg!r}, expected {want_msg!r}"

    code, msg = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name]))
    assert code == "InvalidKeyPair.NotFound", (
        f"after the refused create, DescribeKeyPairs answered code {code!r}"
    )
    want_msg = f"The key pair '{name}' does not exist"
    assert msg == want_msg, (
        f"after the refused create, DescribeKeyPairs answered {msg!r}, expected {want_msg!r}"
    )

    made = ec2.create_key_pair(KeyName=name, KeyType="ed25519", TagSpecifications=tag_spec)
    assert made["KeyName"] == name, f"the control create returned KeyName {made['KeyName']!r}"
    pair = _visible(ec2, name)
    assert (pair["KeyName"], pair["KeyType"], pair["KeyPairId"]) == (
        name, "ed25519", made["KeyPairId"]), (
        f"the control key pair reads {(pair['KeyName'], pair['KeyType'])!r}, expected "
        f"{(name, 'ed25519')!r} with the id CreateKeyPair returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
