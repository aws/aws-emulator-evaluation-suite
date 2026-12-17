"""update-configuration-bundle-unknown-kms-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-unknown-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "triageComponent"
# A well-formed key id that no account creates: the request names a key that does not exist.
_ABSENT_KEY_ID = "00000000-0000-4000-8000-000000000000"
# The model's ConfigurationBundleId and ConfigurationBundleVersion patterns.
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An update naming a kmsKeyArn that does not exist is refused and mints no version, leaving
    the bundle unencrypted; the same update naming a real key then succeeds.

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
        bundleName=_bundle_name(ctx, "nokey"),
        components={_COMPONENT: {"configuration": {"queue": "first"}}},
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

    absent_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{_ABSENT_KEY_ID}"
    code, message = _refusal(
        lambda: agentcore.update_configuration_bundle(
            bundleId=bundle_id,
            components={_COMPONENT: {"configuration": {"queue": "second"}}},
            parentVersionIds=[first_version],
            commitMessage="name a missing key",
            kmsKeyArn=absent_arn,
        )
    )
    # The relayed KMS answer goes on to repeat the key and a per-request suffix;
    # its head states the cause.
    head, _, rest = message.partition(": ")
    expected = ("ValidationException", "The KMS key was not found")
    assert (code, head) == expected, f"expected {expected!r}, got {(code, message)!r}"
    assert "does not exist" in rest, (
        f"the refusal should say the key does not exist, got {message!r}"
    )

    after = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert "kmsKeyArn" not in after, (
        f"a refused update should leave the bundle unencrypted, got {after.get('kmsKeyArn')!r}"
    )
    assert after["versionId"] == first_version, (
        f"a refused update should mint no version; latest is {after['versionId']!r}"
    )
    versions = agentcore.list_configuration_bundle_versions(bundleId=bundle_id)["versions"]
    assert [v["versionId"] for v in versions] == [first_version], (
        f"only the first version should exist after the refusal, got {versions!r}"
    )

    # Legal neighbour: the identical update naming a key that exists is accepted.
    agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"queue": "second"}}},
        parentVersionIds=[first_version],
        commitMessage="name a real key",
        kmsKeyArn=key_arn,
    )
    sealed = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert sealed.get("kmsKeyArn") == key_arn, (
        f"the update naming a real key should encrypt the bundle, got {sealed.get('kmsKeyArn')!r}"
    )


def _refusal(fn):
    """(code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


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
