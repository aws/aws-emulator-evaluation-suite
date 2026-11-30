"""keypair-create-tags-nonexistent-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected
    success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


CHECK = "keypair-create-tags-nonexistent-id-rejected"
GROUP = "tagging"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTags rejects a key-pair id once its key pair is deleted, for every id the
    check ever minted, while CreateTags keeps working against a key pair that still exists."""
    ec2 = ctx.client("ec2")

    control_name = ctx.unique_name("sim2real-behav-kp-tagctl-")
    control = ec2.create_key_pair(KeyName=control_name)
    control_id = control["KeyPairId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_key_pair(KeyPairId=control_id), "InvalidKeyPair.NotFound"
    ))

    gone_ids = []
    for i in range(2):
        name = ctx.unique_name(f"sim2real-behav-kp-taggone-{i}-")
        created = ec2.create_key_pair(KeyName=name)
        key_pair_id = created["KeyPairId"]
        ctx.on_cleanup(_teardown(
            lambda key_pair_id=key_pair_id: ec2.delete_key_pair(KeyPairId=key_pair_id),
            "InvalidKeyPair.NotFound",
        ))
        ec2.create_tags(Resources=[key_pair_id], Tags=[{"Key": "sim2real-tag", "Value": "pre-delete"}])
        described = ec2.describe_key_pairs(KeyPairIds=[key_pair_id])["KeyPairs"][0]
        tag_map = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
        assert tag_map.get("sim2real-tag") == "pre-delete", (
            f"expected the tag on the live key pair {key_pair_id!r}, got {tag_map!r}"
        )
        ec2.delete_key_pair(KeyPairId=key_pair_id)
        gone_ids.append(key_pair_id)

    for key_pair_id in gone_ids:
        code, message = _error(
            lambda key_pair_id=key_pair_id: ec2.create_tags(
                Resources=[key_pair_id], Tags=[{"Key": "sim2real-tag", "Value": "post-delete"}]
            )
        )
        assert code == "InvalidKeyPair.NotFound", (
            f"expected InvalidKeyPair.NotFound for deleted id {key_pair_id!r}, got {code}: {message!r}"
        )
        expected_message = f"The key-pair ID '{key_pair_id}' does not exist"
        assert message == expected_message, f"unexpected message {message!r}"

        code, message = _error(
            lambda key_pair_id=key_pair_id: ec2.describe_key_pairs(KeyPairIds=[key_pair_id])
        )
        assert code == "InvalidKeyPair.NotFound", (
            f"expected the deleted id {key_pair_id!r} to stay gone, got {code}: {message!r}"
        )
        expected_message = f"The keyPairId '{key_pair_id}' does not exist"
        assert message == expected_message, (
            f"expected {expected_message!r} for the deleted id, got {message!r}"
        )

    # CreateTags is not wedged by two straight rejections: it still tags a live key pair.
    ec2.create_tags(Resources=[control_id], Tags=[{"Key": "sim2real-tag", "Value": "still-works"}])
    described = ec2.describe_key_pairs(KeyPairIds=[control_id])["KeyPairs"][0]
    tag_map = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    assert tag_map.get("sim2real-tag") == "still-works", (
        f"expected CreateTags to still work on a live key pair, got tags={tag_map!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
