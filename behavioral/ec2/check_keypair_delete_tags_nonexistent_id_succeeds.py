"""keypair-delete-tags-nonexistent-id-succeeds."""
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


CHECK = "keypair-delete-tags-nonexistent-id-succeeds"
GROUP = "tagging"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags on a key-pair id whose key pair was already deleted answers HTTP 200
    instead of an error, while DeleteTags on a key pair that exists removes the tag."""
    ec2 = ctx.client("ec2")

    live_name = ctx.unique_name("sim2real-behav-kp-deltagctl-")
    live = ec2.create_key_pair(KeyName=live_name)
    live_id = live["KeyPairId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_key_pair(KeyPairId=live_id), "InvalidKeyPair.NotFound"
    ))
    ec2.create_tags(Resources=[live_id], Tags=[{"Key": "sim2real-tag", "Value": "to-remove"}])
    described = ec2.describe_key_pairs(KeyPairIds=[live_id])["KeyPairs"][0]
    tag_map = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    assert tag_map.get("sim2real-tag") == "to-remove", (
        f"expected the setup tag on the live key pair, got {tag_map!r}"
    )

    gone_name = ctx.unique_name("sim2real-behav-kp-deltaggone-")
    gone = ec2.create_key_pair(KeyName=gone_name)
    gone_id = gone["KeyPairId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_key_pair(KeyPairId=gone_id), "InvalidKeyPair.NotFound"
    ))
    ec2.create_tags(Resources=[gone_id], Tags=[{"Key": "sim2real-tag", "Value": "orphaned"}])
    ec2.delete_key_pair(KeyPairId=gone_id)

    code, message = _error(lambda: ec2.describe_key_pairs(KeyPairIds=[gone_id]))
    assert code == "InvalidKeyPair.NotFound", (
        f"expected the deleted key pair {gone_id!r} to be gone, got {code}: {message!r}"
    )
    expected_message = f"The keyPairId '{gone_id}' does not exist"
    assert message == expected_message, f"unexpected message {message!r}"

    # The id no longer resolves to anything, yet DeleteTags does not treat that as an error.
    resp = ec2.delete_tags(Resources=[gone_id], Tags=[{"Key": "sim2real-tag"}])
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"expected DeleteTags on a nonexistent key-pair id to answer 200, got {status}"

    # Contrast: against a key pair that still exists, DeleteTags actually removes the tag.
    ec2.delete_tags(Resources=[live_id], Tags=[{"Key": "sim2real-tag"}])
    described = ec2.describe_key_pairs(KeyPairIds=[live_id])["KeyPairs"][0]
    tag_map = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    assert "sim2real-tag" not in tag_map, (
        f"expected DeleteTags to remove the tag from the live key pair, got {tag_map!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
