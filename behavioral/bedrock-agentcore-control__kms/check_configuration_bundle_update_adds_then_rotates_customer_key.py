"""configuration-bundle-update-adds-then-rotates-customer-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-update-adds-then-rotates-customer-key"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

# ConfigurationBundleId and ConfigurationBundleVersion in the service model
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _scoped_policy(ctx, bundle_name: str) -> str:
    """Account-admin key policy that refuses data-key use outside this one bundle's ARN context."""
    root = f"arn:aws:iam::{ctx.account}:root"
    own = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:configuration-bundle/{bundle_name}-*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "ThisBundleOnly", "Effect": "Deny", "Principal": {"AWS": root},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:ReEncrypt*"], "Resource": "*",
             "Condition": {"StringNotLike": {
                 "kms:EncryptionContext:aws:bedrock-agentcore:configurationBundleArn": own}}},
        ],
    })


def _new_key(ctx, kms, bundle_name: str, label: str) -> str:
    meta = kms.create_key(
        Description=f"configuration bundle {label} key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_scoped_policy(ctx, bundle_name),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _retire_key(kms, kid))
    return meta["Arn"]


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _remove_bundle(ac, bundle_id: str) -> None:
    """Delete the bundle, then read until it is reported gone."""
    try:
        ac.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        try:
            ac.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bundle still readable 45 s after DeleteConfigurationBundle")
        time.sleep(2)


def _shaped(response: dict, bundle_name: str, step: str) -> None:
    """The bundle and version ids a create or update returns follow the model's patterns."""
    bundle_id, version_id = response["bundleId"], response["versionId"]
    assert _BUNDLE_ID.match(bundle_id) and bundle_id.startswith(f"{bundle_name}-"), (
        f"{step} returned a bundleId of {len(bundle_id)} characters that is not the bundle name, "
        "a hyphen and ten characters"
    )
    assert _VERSION_ID.match(version_id), (
        f"{step} returned a versionId of {len(version_id)} characters that is not a lowercase UUID"
    )


def _prompt(text: str) -> dict:
    return {"planner": {"configuration": {"systemPrompt": text, "temperature": 0}}}


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConfigurationBundle adds a customer key to a plain bundle and then moves it to a
    second key; each read names the key and components of the latest version, and the first stays.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    raw = ctx.unique_name()
    name = "".join(ch if ch.isalnum() else "_" for ch in raw)[:100]
    first_key = _new_key(ctx, kms, name, "first")
    second_key = _new_key(ctx, kms, name, "second")

    v1 = ac.create_configuration_bundle(
        bundleName=name, components=_prompt("plain"), tags={"check": CHECK},
    )
    bundle_id = v1["bundleId"]
    ctx.on_cleanup(lambda: _remove_bundle(ac, bundle_id))
    _shaped(v1, name, "CreateConfigurationBundle")
    plain = ac.get_configuration_bundle(bundleId=bundle_id)
    assert "kmsKeyArn" not in plain, (
        f"a bundle created without a key reports kmsKeyArn {plain.get('kmsKeyArn')!r}"
    )

    v2 = ac.update_configuration_bundle(
        bundleId=bundle_id, parentVersionIds=[v1["versionId"]],
        components=_prompt("first key"), kmsKeyArn=first_key, commitMessage="add a key",
    )
    _shaped(v2, name, "the update adding a key")
    after_add = ac.get_configuration_bundle(bundleId=bundle_id)
    assert after_add.get("kmsKeyArn") == first_key, (
        f"after adding a key the bundle reports {after_add.get('kmsKeyArn')!r}, expected the first key"
    )
    assert after_add["versionId"] == v2["versionId"], (
        f"latest version is {after_add['versionId']!r}, expected the one the update returned"
    )
    assert after_add["components"] == _prompt("first key"), (
        f"components under the first key read back as {after_add['components']!r}"
    )

    v3 = ac.update_configuration_bundle(
        bundleId=bundle_id, parentVersionIds=[v2["versionId"]],
        components=_prompt("second key"), kmsKeyArn=second_key, commitMessage="move key",
    )
    _shaped(v3, name, "the update moving the key")
    after_move = ac.get_configuration_bundle(bundleId=bundle_id)
    assert after_move.get("kmsKeyArn") == second_key, (
        f"after the key move the bundle reports {after_move.get('kmsKeyArn')!r}, "
        "expected the second key"
    )
    assert after_move["versionId"] == v3["versionId"], (
        f"latest version is {after_move['versionId']!r}, expected the one the key move returned"
    )
    assert after_move["components"] == _prompt("second key"), (
        f"components under the second key read back as {after_move['components']!r}"
    )

    first = ac.get_configuration_bundle_version(bundleId=bundle_id, versionId=v1["versionId"])
    assert first["components"] == _prompt("plain"), (
        f"the first version's components changed to {first['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
