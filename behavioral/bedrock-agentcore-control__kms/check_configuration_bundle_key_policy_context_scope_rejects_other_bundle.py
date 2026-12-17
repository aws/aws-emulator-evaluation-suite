"""configuration-bundle-key-policy-context-scope-rejects-other-bundle."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-key-policy-context-scope-rejects-other-bundle"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT_KEY = "kms:EncryptionContext:aws:bedrock-agentcore:configurationBundleArn"
# ConfigurationBundleId in the service model: the bundle name, a hyphen and ten characters
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")


def _bundle_name(ctx) -> str:
    """A unique bundle name: a letter first, then letters, digits and underscores."""
    raw = ctx.unique_name()
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:100]


def _key_policy(ctx, admitted: list[str]) -> str:
    """Account-admin key policy that denies data-key use outside the admitted bundles' context."""
    root = f"arn:aws:iam::{ctx.account}:root"
    patterns = [
        f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:configuration-bundle/{name}-*"
        for name in admitted
    ]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "OnlyAdmittedBundles", "Effect": "Deny", "Principal": {"AWS": root},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringNotLike": {_CONTEXT_KEY: patterns}}},
        ],
    })


def _refusal(ctx, ac, **kwargs) -> tuple[str, str]:
    """(code, message) of a refused CreateConfigurationBundle; an accepted one is cleaned up and raises."""
    try:
        result = ac.create_configuration_bundle(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda bid=result["bundleId"]: _delete_bundle(ac, bid))
    raise AssertionError(f"expected the create to be refused, but it made bundle {result['bundleId']!r}")


def _delete_bundle(ac, bundle_id: str) -> None:
    """Delete one bundle and wait until a read reports it gone."""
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
            raise AssertionError("configuration bundle still readable 45 s after its delete")
        time.sleep(2)


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _bundle_names(ac) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ac.list_configuration_bundles(**kwargs)
        names.update(b["bundleName"] for b in page["bundles"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key policy scoped to one bundle's ARN context lets that bundle encrypt under the key and
    refuses another bundle until the policy admits it, so the service binds each bundle's own ARN.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    admitted = _bundle_name(ctx)
    outsider = _bundle_name(ctx)

    key = kms.create_key(
        Description="configuration bundle key scoped by bundle ARN context",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_key_policy(ctx, [admitted]),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_deletion(kms, kid))

    components = {"assistant": {"configuration": {"systemPrompt": "Answer in one line."}}}

    made = ac.create_configuration_bundle(
        bundleName=admitted, components=components, kmsKeyArn=key_arn,
        tags={"check": CHECK},
    )
    ctx.on_cleanup(lambda bid=made["bundleId"]: _delete_bundle(ac, bid))
    assert _BUNDLE_ID.match(made["bundleId"]) and made["bundleId"].startswith(f"{admitted}-"), (
        f"CreateConfigurationBundle returned a bundleId of {len(made['bundleId'])} characters "
        "that is not the bundle name, a hyphen and ten characters"
    )
    got = ac.get_configuration_bundle(bundleId=made["bundleId"])
    assert got.get("kmsKeyArn") == key_arn, (
        f"admitted bundle reports kmsKeyArn {got.get('kmsKeyArn')!r}, expected the check's key"
    )
    assert got["components"] == components, (
        f"admitted bundle components read back as {got['components']!r}, expected {components!r}"
    )

    code, message = _refusal(
        ctx, ac, bundleName=outsider, components=components, kmsKeyArn=key_arn,
        tags={"check": CHECK},
    )
    # the sentence after the key names the calling principal and a request id, never graded
    head = message.partition(" User: ")[0]
    assert (code, head) == (
        "AccessDeniedException",
        f"The caller does not have permission to use the KMS key: {key_arn}.",
    ), f"a bundle outside the key policy's context scope got {(code, head)!r}"
    assert outsider not in _bundle_names(ac), (
        "the refused bundle is listed by ListConfigurationBundles"
    )

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_policy(ctx, [admitted, outsider]))
    created = None
    for attempt in range(8):
        try:
            created = ac.create_configuration_bundle(
                bundleName=outsider, components=components, kmsKeyArn=key_arn,
                tags={"check": CHECK},
            )
            break
        except ClientError as exc:
            # a key policy change takes effect eventually; only the graded refusal is waited out
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    ctx.on_cleanup(lambda bid=created["bundleId"]: _delete_bundle(ac, bid))
    assert _BUNDLE_ID.match(created["bundleId"]) and created["bundleId"].startswith(f"{outsider}-"), (
        f"the admitted create returned a bundleId of {len(created['bundleId'])} characters "
        "that is not the bundle name, a hyphen and ten characters"
    )
    reread = ac.get_configuration_bundle(bundleId=created["bundleId"])
    assert reread.get("kmsKeyArn") == key_arn and reread["components"] == components, (
        f"once admitted, the bundle reads back kmsKeyArn {reread.get('kmsKeyArn')!r} "
        f"and components {reread['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
