"""create-key-pair-unlisted-key-format-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-pair-unlisted-key-format-rejected"
GROUP = "request-validation"
SERVICES = ["ec2"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the key name."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, not refused: key {answer.get('KeyName')!r}")


def _pairs_named(ec2, name: str) -> list[dict]:
    return ec2.describe_key_pairs(
        Filters=[{"Name": "key-name", "Values": [name]}]
    )["KeyPairs"]


def _poll_pairs(ec2, name: str, want: int, budget_s: float = 60.0) -> list[dict]:
    """Read the pairs named ``name`` until ``want`` of them are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        pairs = _pairs_named(ec2, name)
        if len(pairs) == want or time.monotonic() > deadline:
            return pairs
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKeyPair accepts only pem or ppk as KeyFormat: an unlisted format such as der is refused
    with InvalidParameterValue and stores no key, while ppk under the same name creates the pair.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-kp-")
    tagging = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    # DeleteKeyPair by name answers success for an absent pair, so this is safe before the create.
    ctx.on_cleanup(lambda: ec2.delete_key_pair(KeyName=name))

    code, message = _refusal(lambda: ec2.create_key_pair(
        KeyName=name, KeyFormat="der", TagSpecifications=tagging,
    ))
    assert (code, message) == (
        "InvalidParameterValue",
        "1 validation error detected: Value 'der' at 'keyFormat' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ppk, pem]",
    ), f"KeyFormat der was refused as {code!r}: {message!r}"
    assert _pairs_named(ec2, name) == [], "the refused request still stored a key pair"

    made = ec2.create_key_pair(KeyName=name, KeyFormat="ppk", TagSpecifications=tagging)
    assert made["KeyName"] == name, f"CreateKeyPair answered for key {made['KeyName']!r}"
    assert re.fullmatch(r"key-[0-9a-f]{8,17}", made["KeyPairId"]), (
        f"the created key pair id is not of the key- form ({len(made['KeyPairId'])} characters)"
    )
    assert made["KeyMaterial"].startswith("PuTTY-User-Key-File-"), (
        "ppk was requested but the key material does not open with the PuTTY private key header"
    )
    pairs = _poll_pairs(ec2, name, 1)
    assert [(p["KeyName"], p["KeyPairId"]) for p in pairs] == [(name, made["KeyPairId"])], (
        f"DescribeKeyPairs listed {[(p['KeyName'], p['KeyPairId']) for p in pairs]!r} for the name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
