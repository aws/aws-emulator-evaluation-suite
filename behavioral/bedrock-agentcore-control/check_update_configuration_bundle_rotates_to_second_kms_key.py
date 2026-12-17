"""update-configuration-bundle-rotates-to-second-kms-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-rotates-to-second-kms-key"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "drafterComponent"
# The model's ConfigurationBundleId and ConfigurationBundleVersion patterns.
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _new_key(kms, label: str) -> str:
    return kms.create_key(
        Description=f"sim2real-{CHECK}-{label}",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Naming a different kmsKeyArn on an encrypted bundle re-wraps it under the new key: the
    bundle and every version, the earlier one included, then report the second key and still
    decrypt.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    agentcore = ctx.client("bedrock-agentcore-control")

    first_key = _new_key(kms, "first")
    ctx.on_cleanup(lambda k=first_key: _schedule_key_deletion(kms, k))
    second_key = _new_key(kms, "second")
    ctx.on_cleanup(lambda k=second_key: _schedule_key_deletion(kms, k))

    created = agentcore.create_configuration_bundle(
        bundleName=_bundle_name(ctx, "rotate"),
        components={_COMPONENT: {"configuration": {"tone": "under-first-key"}}},
        commitMessage="encrypted under the first key",
        kmsKeyArn=first_key,
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    first_version = created["versionId"]
    ctx.on_cleanup(lambda b=bundle_id: _delete_bundle_and_wait(agentcore, b))
    assert _BUNDLE_ID.match(bundle_id), (
        f"bundleId should match the model's pattern, got {len(bundle_id)} chars"
    )
    assert _VERSION_ID.match(first_version), "the first versionId should be a lowercase UUID"

    start = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert start.get("kmsKeyArn") == first_key, (
        f"a bundle created with a key should report it, got {start.get('kmsKeyArn')!r}"
    )

    rotated = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"tone": "under-second-key"}}},
        parentVersionIds=[first_version],
        commitMessage="rotate to the second key",
        kmsKeyArn=second_key,
    )
    second_version = rotated["versionId"]
    assert _VERSION_ID.match(second_version), (
        "the rotating update's versionId should be a lowercase UUID"
    )

    latest = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert latest.get("kmsKeyArn") == second_key, (
        f"after rotation the bundle should report the second key, got {latest.get('kmsKeyArn')!r}"
    )
    tone = latest["components"][_COMPONENT]["configuration"]["tone"]
    assert tone == "under-second-key", f"the rotated version should decrypt, got {tone!r}"

    rewrapped = agentcore.get_configuration_bundle_version(
        bundleId=bundle_id, versionId=second_version
    )
    assert rewrapped.get("kmsKeyArn") == second_key, (
        f"the rotating version should report the second key, got {rewrapped.get('kmsKeyArn')!r}"
    )
    new_tone = rewrapped["components"][_COMPONENT]["configuration"]["tone"]
    assert new_tone == "under-second-key", (
        f"the rotating version read by id should decrypt, got {new_tone!r}"
    )

    earlier = agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=first_version)
    # The re-wrap moves the bundle's one data key, so the earlier version reports the new key too.
    assert earlier.get("kmsKeyArn") == second_key, (
        "the version written before rotation should report the second key, got "
        f"{earlier.get('kmsKeyArn')!r}"
    )
    earlier_tone = earlier["components"][_COMPONENT]["configuration"]["tone"]
    assert earlier_tone == "under-first-key", (
        f"the version written before rotation should still decrypt, got {earlier_tone!r}"
    )
    assert second_version != first_version, (
        f"the rotating update should mint a new version, got {second_version!r} twice"
    )


def _bundle_name(ctx, tag: str) -> str:
    raw = ctx.unique_name(f"sim2real{tag}")
    cleaned = "".join(c for c in raw if c.isalnum() or c == "_")
    return cleaned[:90]


def _delete_bundle_and_wait(agentcore, bundle_id: str) -> None:
    """Delete the bundle and wait until a read answers not-found, so the key outlives it."""
    try:
        agentcore.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            agentcore.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bundle {bundle_id} still readable 60 s after its delete")
        time.sleep(2)


def _schedule_key_deletion(kms, key_arn: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
