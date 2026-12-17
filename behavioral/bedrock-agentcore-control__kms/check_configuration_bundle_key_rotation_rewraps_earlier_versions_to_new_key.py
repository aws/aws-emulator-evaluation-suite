"""configuration-bundle-key-rotation-rewraps-earlier-versions-to-new-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-key-rotation-rewraps-earlier-versions-to-new-key"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CTX_KEY = "aws:bedrock-agentcore:configurationBundleArn"
_VERSION = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _policy(account: str, fence: str | None = None) -> str:
    """Root administers the key; with ``fence`` the account may not use it for that bundle ARN pattern."""
    root = f"arn:aws:iam::{account}:root"
    statements = [{"Sid": "RootAdmin", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": "kms:*", "Resource": "*"}]
    if fence:
        statements.append({
            "Sid": "FenceBundle", "Effect": "Deny", "Principal": {"AWS": root},
            "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey"],
            "Resource": "*",
            "Condition": {"StringLike": {f"kms:EncryptionContext:{_CTX_KEY}": fence}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _schedule(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _make_key(ctx, kms, label: str) -> tuple[str, str]:
    meta = kms.create_key(
        Description=f"sim2real-xsvc bundle {label} key", KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT", Policy=_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _schedule(kms, kid))
    return meta["KeyId"], meta["Arn"]


def _drop_bundle(ac, bundle_id: str) -> None:
    """Delete the bundle and read until the service answers not-found."""
    try:
        ac.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            ac.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the bundle still reads 60 s after its delete")
        time.sleep(2)


def _fence_in_force(kms, key_id: str, bundle_arn: str) -> None:
    """Encrypt under the bundle's context until the new key policy refuses it."""
    for attempt in range(10):
        try:
            kms.encrypt(KeyId=key_id, Plaintext=b"probe", EncryptionContext={_CTX_KEY: bundle_arn})
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException":
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the fencing key policy never refused a direct Encrypt under the bundle context")


def _components(prompt: str) -> dict:
    return {"assistant": {"configuration": {"systemPrompt": prompt, "temperature": 0}}}


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Moving a bundle to a second key re-wraps its data key: every earlier version then reads with
    the first key fenced off, and fencing the second key instead is what refuses those reads.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    name = "sim2real_xsvc_" + ctx.unique_name("")
    first_id, first_arn = _make_key(ctx, kms, "first")
    second_id, second_arn = _make_key(ctx, kms, "second")
    fence = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:configuration-bundle/{name}-*"

    made = ac.create_configuration_bundle(
        bundleName=name, components=_components("written under the first key"),
        kmsKeyArn=first_arn, tags={"sim2real": CHECK},
    )
    bundle_id, v1 = made["bundleId"], made["versionId"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(ac, bid))
    bundle_arn = made["bundleArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:configuration-bundle/"
        rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", bundle_arn,
    ), f"CreateConfigurationBundle returned a bundleArn of {len(bundle_arn)} characters not of the documented form"
    assert bundle_arn.endswith(f"/{bundle_id}"), "the bundleArn does not end with the returned bundleId"
    assert _VERSION.fullmatch(v1), f"the first versionId has {len(v1)} characters, not a lowercase UUID"

    moved = ac.update_configuration_bundle(
        bundleId=bundle_id, parentVersionIds=[v1], kmsKeyArn=second_arn,
        components=_components("written under the second key"), commitMessage="move to the second key",
    )
    v2 = moved["versionId"]
    assert _VERSION.fullmatch(v2) and v2 != v1, (
        f"the key move returned a versionId of {len(v2)} characters, same as the first: {v2 == v1}"
    )
    latest = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (latest.get("kmsKeyArn"), latest["versionId"]) == (second_arn, v2), (
        f"after the move the bundle reads key is second: {latest.get('kmsKeyArn') == second_arn}, "
        f"latest is the move: {latest['versionId'] == v2}"
    )

    kms.put_key_policy(KeyId=first_id, PolicyName="default", Policy=_policy(ctx.account, fence))
    ctx.on_cleanup(lambda: kms.put_key_policy(KeyId=first_id, PolicyName="default",
                                              Policy=_policy(ctx.account)))
    _fence_in_force(kms, first_id, bundle_arn)
    for version, prompt in ((v1, "written under the first key"), (v2, "written under the second key")):
        read = ac.get_configuration_bundle_version(bundleId=bundle_id, versionId=version)
        assert read["components"] == _components(prompt), (
            f"with the first key fenced, version {'one' if version == v1 else 'two'} reads "
            f"components {read['components']!r}"
        )
        assert read.get("kmsKeyArn") == second_arn, (
            f"version {'one' if version == v1 else 'two'} reports key is second: "
            f"{read.get('kmsKeyArn') == second_arn}, is first: {read.get('kmsKeyArn') == first_arn}"
        )
    kms.put_key_policy(KeyId=first_id, PolicyName="default", Policy=_policy(ctx.account))

    kms.put_key_policy(KeyId=second_id, PolicyName="default", Policy=_policy(ctx.account, fence))
    ctx.on_cleanup(lambda: kms.put_key_policy(KeyId=second_id, PolicyName="default",
                                              Policy=_policy(ctx.account)))
    _fence_in_force(kms, second_id, bundle_arn)
    try:
        leaked = ac.get_configuration_bundle_version(bundleId=bundle_id, versionId=v1)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"version one read with the second key fenced: {leaked['components']!r}")
    assert got[0] == "AccessDeniedException", f"the fenced read of version one answered {got!r}"
    head = got[1].partition(" User: ")[0]
    assert head == f"The caller does not have permission to use the KMS key: {second_arn}.", (
        f"the fenced read of version one answered message {head!r}"
    )

    kms.put_key_policy(KeyId=second_id, PolicyName="default", Policy=_policy(ctx.account))
    back = None
    for attempt in range(10):
        try:
            back = ac.get_configuration_bundle_version(bundleId=bundle_id, versionId=v1)
            break
        except ClientError as exc:
            # a lifted key policy reaches KMS eventually; only the graded refusal is waited out
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    assert back["components"] == _components("written under the first key"), (
        f"once the second key admits the bundle again, version one reads {back['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
