"""configuration-bundle-key-rotation-rejected-while-old-key-denies-reencrypt."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-key-rotation-rejected-while-old-key-denies-reencrypt"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]
_VERSION = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _key_policy(account: str, *, no_rewrap: bool) -> str:
    """Root administers the key; ``no_rewrap`` withholds only re-encryption from the account."""
    root = f"arn:aws:iam::{account}:root"
    body = [{"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"}]
    if no_rewrap:
        body.append({"Sid": "NoRewrap", "Effect": "Deny", "Principal": {"AWS": root},
                     "Action": ["kms:ReEncryptFrom", "kms:ReEncryptTo"], "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _gone_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _remove(ac, bundle_id: str) -> None:
    """DeleteConfigurationBundle, then poll until GetConfigurationBundle is not-found."""
    try:
        ac.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 60
    while time.monotonic() < stop:
        try:
            ac.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bundle was still readable a minute after it was deleted")


def _prompt(text: str) -> dict:
    return {"triage": {"configuration": {"systemPrompt": text}}}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While the bundle's key withholds ReEncrypt, a same-key update still commits but moving it to
    another key is refused and leaves key and version as they were; with ReEncrypt back it moves.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    name = "sim2real_xsvc_" + ctx.unique_name("")

    keys = {}
    for label, no_rewrap in (("held", True), ("target", False)):
        meta = kms.create_key(
            Description=f"sim2real-xsvc rotation {label} key", KeySpec="SYMMETRIC_DEFAULT",
            KeyUsage="ENCRYPT_DECRYPT", Policy=_key_policy(ctx.account, no_rewrap=no_rewrap),
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        )["KeyMetadata"]
        ctx.on_cleanup(lambda kid=meta["KeyId"]: _gone_key(kms, kid))
        keys[label] = meta
    held, target = keys["held"]["Arn"], keys["target"]["Arn"]

    first = ac.create_configuration_bundle(
        bundleName=name, components=_prompt("triage by product"), kmsKeyArn=held,
        tags={"sim2real": CHECK},
    )
    bundle_id = first["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _remove(ac, bid))
    assert bundle_id.startswith(f"{name}-") and len(bundle_id) == len(name) + 11, (
        f"CreateConfigurationBundle returned a bundleId of {len(bundle_id)} characters, "
        f"expected the name, a hyphen and ten characters ({len(name) + 11})"
    )
    assert _VERSION.fullmatch(first["versionId"]), (
        f"CreateConfigurationBundle returned a versionId of {len(first['versionId'])} characters, not a lowercase UUID"
    )

    same_key = ac.update_configuration_bundle(
        bundleId=bundle_id, parentVersionIds=[first["versionId"]],
        components=_prompt("triage by region"), commitMessage="same key edit",
    )
    assert _VERSION.fullmatch(same_key["versionId"]) and same_key["versionId"] != first["versionId"], (
        f"the same-key edit returned a versionId of {len(same_key['versionId'])} characters, "
        f"same as the first: {same_key['versionId'] == first['versionId']}"
    )
    kept = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (kept.get("kmsKeyArn"), kept["versionId"], kept["components"]) == (
        held, same_key["versionId"], _prompt("triage by region")
    ), (
        f"after the same-key edit the bundle reads key is held: {kept.get('kmsKeyArn') == held}, "
        f"latest is the edit: {kept['versionId'] == same_key['versionId']}, components {kept['components']!r}"
    )

    move = dict(bundleId=bundle_id, parentVersionIds=[same_key["versionId"]], kmsKeyArn=target,
                components=_prompt("triage by severity"), commitMessage="rotate the key")
    try:
        surprise = ac.update_configuration_bundle(**move)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the rotation was accepted as a new version of {len(surprise['versionId'])} characters")
    head = got[1].partition(" User: ")[0]
    assert (got[0], head) == (
        # the refusal names the key the request asked for, not the one withholding ReEncrypt
        "AccessDeniedException", f"The caller does not have permission to use the KMS key: {target}."
    ), (
        f"rotation off a key that withholds ReEncrypt answered {got[0]!r}; the message names the held "
        f"key: {held in head}, the target key: {target in head}"
    )

    after = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (after.get("kmsKeyArn"), after["versionId"], after["components"]) == (
        held, same_key["versionId"], _prompt("triage by region")
    ), (
        f"after the refused rotation the bundle reads key is held: {after.get('kmsKeyArn') == held}, "
        f"latest unchanged: {after['versionId'] == same_key['versionId']}, components {after['components']!r}"
    )

    kms.put_key_policy(KeyId=keys["held"]["KeyId"], PolicyName="default",
                       Policy=_key_policy(ctx.account, no_rewrap=False))
    rotated = None
    for attempt in range(10):
        try:
            rotated = ac.update_configuration_bundle(**move)
            break
        except ClientError as exc:
            # the restored key policy reaches KMS eventually; only the graded refusal is waited out
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    assert _VERSION.fullmatch(rotated["versionId"]) and rotated["versionId"] not in (
        first["versionId"], same_key["versionId"]
    ), (
        f"the rotation returned a versionId of {len(rotated['versionId'])} characters, "
        f"reusing an earlier one: {rotated['versionId'] in (first['versionId'], same_key['versionId'])}"
    )
    final = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (final.get("kmsKeyArn"), final["versionId"], final["components"]) == (
        target, rotated["versionId"], _prompt("triage by severity")
    ), (
        f"once ReEncrypt is allowed the bundle reads key is target: {final.get('kmsKeyArn') == target}, "
        f"latest is the rotation: {final['versionId'] == rotated['versionId']}, components {final['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
