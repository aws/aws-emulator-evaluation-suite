"""delete-key-pair-name-and-id-of-different-pairs."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-pair-name-and-id-of-different-pairs"
GROUP = "key-pairs"
SERVICES = ["ec2"]


def _gone(call):
    """Re-raises everything but InvalidKeyPair.NotFound, so a teardown failure surfaces."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
            raise


def _make(ec2, name):
    made = ec2.create_key_pair(
        KeyName=name,
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    return made["KeyPairId"]


def _shaped(pair_id, what):
    """Asserts a KeyPairId has the documented key- plus 17 hex digits form."""
    assert re.fullmatch(r"key-[0-9a-f]{17}", str(pair_id)), (
        f"CreateKeyPair for {what} returned a KeyPairId shaped {str(pair_id)[:4]!r} of length {len(str(pair_id))}"
    )


def _names_left(ec2, names, want, what):
    """Polls DescribeKeyPairs until the surviving names equal ``want``; raises on timeout."""
    deadline = time.monotonic() + 60
    while True:
        found = ec2.describe_key_pairs(Filters=[{"Name": "key-name", "Values": names}])["KeyPairs"]
        left = sorted(k["KeyName"] for k in found)
        if left == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{what}: {len(left)} pair(s) remained, {[names.index(n) for n in left]!r} by "
                f"position in {len(names)} created names, expected {[names.index(n) for n in want]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "plane:control")
def run(ctx) -> None:
    """A DeleteKeyPair carrying KeyPairId of one pair and KeyName of another deletes only the pair
    the KeyPairId names; the pair the KeyName names survives and still deletes by its name.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteKeyPair.html
    """
    ec2 = ctx.client("ec2")
    by_id = ctx.unique_name("sim2real-kpid-")
    by_name = ctx.unique_name("sim2real-kpnm-")
    id_target = _make(ec2, by_id)
    ctx.on_cleanup(lambda pid=id_target: _gone(lambda: ec2.delete_key_pair(KeyPairId=pid)))
    name_target = _make(ec2, by_name)
    ctx.on_cleanup(lambda pid=name_target: _gone(lambda: ec2.delete_key_pair(KeyPairId=pid)))
    _shaped(id_target, "the pair deleted by id")
    _shaped(name_target, "the pair named by KeyName")
    assert id_target != name_target, "two CreateKeyPair calls returned the same KeyPairId"

    answer = ec2.delete_key_pair(KeyName=by_name, KeyPairId=id_target)
    assert answer.get("Return") is True, f"the mixed DeleteKeyPair returned {answer!r}"
    echoed = answer.get("KeyPairId")
    assert echoed == id_target, (
        "the mixed DeleteKeyPair echoed "
        + ("the KeyName pair's id" if echoed == name_target else f"an id shaped {str(echoed)[:4]!r}")
        + ", not the KeyPairId it was given"
    )

    _names_left(ec2, [by_id, by_name], [by_name], "after the mixed delete")

    second = ec2.delete_key_pair(KeyName=by_name)
    assert second.get("Return") is True and second.get("KeyPairId") == name_target, (
        f"deleting the surviving pair by its KeyName returned Return={second.get('Return')!r}, "
        f"id matches={second.get('KeyPairId') == name_target!r}"
    )
    _names_left(ec2, [by_id, by_name], [], "after both deletes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
