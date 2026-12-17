"""update-configuration-bundle-adds-kms-key-to-unencrypted-bundle."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-adds-kms-key-to-unencrypted-bundle"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "plannerComponent"
# The model's ConfigurationBundleId and ConfigurationBundleVersion patterns.
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bundle created without kmsKeyArn gains the customer key once an update names it: the
    latest read reports that key and decrypts the new content, and the older version still reads.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    agentcore = ctx.client("bedrock-agentcore-control")

    key_arn = kms.create_key(
        Description=f"sim2real-{CHECK}",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    name = _bundle_name(ctx, "addkey")
    created = agentcore.create_configuration_bundle(
        bundleName=name,
        components={_COMPONENT: {"configuration": {"prompt": "plain-first"}}},
        commitMessage="unencrypted first version",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    first_version = created["versionId"]
    ctx.on_cleanup(lambda b=bundle_id: _delete_bundle_and_wait(agentcore, b))
    assert _BUNDLE_ID.match(bundle_id), (
        f"bundleId should match the model's pattern, got {len(bundle_id)} chars"
    )
    assert _VERSION_ID.match(first_version), "the first versionId should be a lowercase UUID"

    before = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert "kmsKeyArn" not in before, (
        f"a bundle created without kmsKeyArn should report none, got {before.get('kmsKeyArn')!r}"
    )

    updated = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"prompt": "sealed-second"}}},
        parentVersionIds=[first_version],
        commitMessage="add customer key",
        kmsKeyArn=key_arn,
    )
    second_version = updated["versionId"]
    assert _VERSION_ID.match(second_version), (
        "the encrypting update's versionId should be a lowercase UUID"
    )
    assert second_version != first_version, (
        f"the encrypting update should mint a new version, got the first one back {second_version!r}"
    )

    latest = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert latest.get("kmsKeyArn") == key_arn, (
        f"after the update the bundle should report the added key, got {latest.get('kmsKeyArn')!r}"
    )
    assert latest["versionId"] == second_version, (
        f"the latest read should be the encrypting version {second_version!r}, got {latest['versionId']!r}"
    )
    prompt = latest["components"][_COMPONENT]["configuration"]["prompt"]
    assert prompt == "sealed-second", (
        f"the encrypted component should decrypt to 'sealed-second', got {prompt!r}"
    )

    sealed = agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=second_version)
    assert sealed.get("kmsKeyArn") == key_arn, (
        f"the encrypting version should report the added key, got {sealed.get('kmsKeyArn')!r}"
    )

    older = agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=first_version)
    old_prompt = older["components"][_COMPONENT]["configuration"]["prompt"]
    assert old_prompt == "plain-first", (
        f"the version written before the key was added should still read 'plain-first', got {old_prompt!r}"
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
