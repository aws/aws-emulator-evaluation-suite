"""update-configuration-bundle-without-kms-key-keeps-encryption."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-without-kms-key-keeps-encryption"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "reviewerComponent"
# The model's ConfigurationBundleId and ConfigurationBundleVersion patterns.
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Customer-key encryption cannot be removed: an update that omits kmsKeyArn leaves the bundle
    and its new version on the same key, and the new content still decrypts.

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

    created = agentcore.create_configuration_bundle(
        bundleName=_bundle_name(ctx, "keepkey"),
        components={_COMPONENT: {"configuration": {"rubric": "strict"}}},
        commitMessage="encrypted first version",
        kmsKeyArn=key_arn,
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(lambda b=bundle_id: _delete_bundle_and_wait(agentcore, b))
    assert _BUNDLE_ID.match(bundle_id), (
        f"bundleId should match the model's pattern, got {len(bundle_id)} chars"
    )
    assert _VERSION_ID.match(created["versionId"]), "the first versionId should be a lowercase UUID"

    updated = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"rubric": "lenient"}}},
        parentVersionIds=[created["versionId"]],
        commitMessage="content change only",
    )
    new_version = updated["versionId"]
    assert _VERSION_ID.match(new_version), "the update's versionId should be a lowercase UUID"

    latest = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert latest.get("kmsKeyArn") == key_arn, (
        f"an update without kmsKeyArn should keep the bundle's key, got {latest.get('kmsKeyArn')!r}"
    )
    assert latest["versionId"] == new_version, (
        f"the latest read should be {new_version!r}, got {latest['versionId']!r}"
    )
    rubric = latest["components"][_COMPONENT]["configuration"]["rubric"]
    assert rubric == "lenient", f"the new content should decrypt to 'lenient', got {rubric!r}"

    version_view = agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=new_version)
    assert version_view.get("kmsKeyArn") == key_arn, (
        f"the version written without kmsKeyArn should still be under the key, got "
        f"{version_view.get('kmsKeyArn')!r}"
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
