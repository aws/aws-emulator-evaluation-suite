"""configuration-bundle-key-move-rejected-when-target-key-excludes-bundle."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-key-move-rejected-when-target-key-excludes-bundle"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

# ConfigurationBundleId and ConfigurationBundleVersion in the service model
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _policy(ctx, bundle_names: list[str]) -> str:
    """Admin key policy whose crypto use is limited to the named bundles' ARN contexts."""
    root = f"arn:aws:iam::{ctx.account}:root"
    scopes = [
        f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:configuration-bundle/{n}-*"
        for n in bundle_names
    ]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "NamedBundlesOnly", "Effect": "Deny", "Principal": {"AWS": root},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:ReEncrypt*"], "Resource": "*",
             "Condition": {"StringNotLike": {
                 "kms:EncryptionContext:aws:bedrock-agentcore:configurationBundleArn": scopes}}},
        ],
    })


def _safe(codes, fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _delete_and_confirm(ac, bundle_id: str) -> None:
    _safe(("ResourceNotFoundException",), lambda: ac.delete_configuration_bundle(bundleId=bundle_id))
    deadline = time.monotonic() + 45
    while True:
        try:
            ac.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bundle still answers GetConfigurationBundle 45 s after delete")
        time.sleep(2)


def _key(ctx, kms, label: str, bundle_names: list[str]) -> str:
    meta = kms.create_key(
        Description=f"configuration bundle key move {label}",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_policy(ctx, bundle_names),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _safe(("NotFoundException",), lambda: (
        kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))))
    return meta["Arn"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an encrypted bundle to a key whose policy excludes that bundle's context is refused
    and leaves the bundle on its old key and version; once the key admits it, the same move lands.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    bundle = "".join(c if c.isalnum() else "_" for c in ctx.unique_name())[:100]
    other = "".join(c if c.isalnum() else "_" for c in ctx.unique_name())[:100]
    home_key = _key(ctx, kms, "home", [bundle])
    target_key = _key(ctx, kms, "target", [other])

    before = {"router": {"configuration": {"systemPrompt": "route by topic"}}}
    after = {"router": {"configuration": {"systemPrompt": "route by urgency"}}}
    made = ac.create_configuration_bundle(
        bundleName=bundle, components=before, kmsKeyArn=home_key, tags={"check": CHECK},
    )
    bundle_id = made["bundleId"]
    ctx.on_cleanup(lambda: _delete_and_confirm(ac, bundle_id))
    assert _BUNDLE_ID.match(bundle_id) and bundle_id.startswith(f"{bundle}-"), (
        f"CreateConfigurationBundle returned a bundleId of {len(bundle_id)} characters that is not "
        "the bundle name, a hyphen and ten characters"
    )
    assert _VERSION_ID.match(made["versionId"]), (
        f"CreateConfigurationBundle returned a versionId of {len(made['versionId'])} characters "
        "that is not a lowercase UUID"
    )

    move = dict(bundleId=bundle_id, parentVersionIds=[made["versionId"]], components=after,
                kmsKeyArn=target_key, commitMessage="move to the target key")
    try:
        result = ac.update_configuration_bundle(**move)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"the key move was accepted as version {result['versionId']!r}")
    # the text after the key names the calling principal and a request id, never graded
    head = message.partition(" User: ")[0]
    assert (code, head) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {target_key}.",
    ), f"a move to a key that excludes the bundle got {(code, head)!r}"

    held = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (held.get("kmsKeyArn"), held["versionId"], held["components"]) == (
        home_key, made["versionId"], before
    ), (
        "after the refused move the bundle reads "
        f"{(held.get('kmsKeyArn') == home_key, held['versionId'] == made['versionId'], held['components'])!r}"
    )

    kms.put_key_policy(KeyId=target_key, PolicyName="default", Policy=_policy(ctx, [other, bundle]))
    moved = None
    for attempt in range(8):
        try:
            moved = ac.update_configuration_bundle(**move)
            break
        except ClientError as exc:
            # a key policy change takes effect eventually; only the graded refusal is waited out
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    assert _VERSION_ID.match(moved["versionId"]) and moved["versionId"] != made["versionId"], (
        f"the admitted move returned a versionId of {len(moved['versionId'])} characters that is "
        "not a new lowercase UUID"
    )
    now = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (now.get("kmsKeyArn"), now["versionId"], now["components"]) == (
        target_key, moved["versionId"], after
    ), (
        "after the key admits the bundle it reads "
        f"{(now.get('kmsKeyArn') == target_key, now['versionId'] == moved['versionId'], now['components'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
