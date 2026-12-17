"""create-key-pair-non-ascii-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-pair-non-ascii-name-rejected"
GROUP = "key-pairs"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _listed(ec2, name: str) -> list:
    """Key pair names DescribeKeyPairs returns under a key-name filter for name."""
    pairs = ec2.describe_key_pairs(Filters=[{"Name": "key-name", "Values": [name]}])["KeyPairs"]
    return [p["KeyName"] for p in pairs]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKeyPair refuses a KeyName holding a non-ASCII character and creates no key pair,
    while the same name with an ASCII letter in its place is created.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-behav-keyascii-")
    marker = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": "1"}]}]

    plain = base + "e"
    made = ec2.create_key_pair(KeyName=plain, KeyType="ed25519", TagSpecifications=marker)
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_key_pair(KeyPairId=made["KeyPairId"]), "InvalidKeyPair.NotFound")
    )
    assert made["KeyName"] == plain, f"the ASCII name was stored as {made['KeyName']!r}"
    deadline = time.monotonic() + 60
    while _listed(ec2, plain) != [plain]:
        if time.monotonic() > deadline:
            raise AssertionError(f"the ASCII-named pair lists as {_listed(ec2, plain)!r}")
        time.sleep(1)

    accented = base + "é"
    got = _refusal(
        lambda: ec2.create_key_pair(KeyName=accented, KeyType="ed25519", TagSpecifications=marker)
    )
    want = (
        "InvalidParameterValue",
        "Value for parameter KeyName is invalid. Character sets beyond ASCII are not supported.",
    )
    assert got == want, f"a non-ASCII KeyName answered {got!r}, expected {want!r}"
    assert _listed(ec2, accented) == [], f"the refused name lists as {_listed(ec2, accented)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
