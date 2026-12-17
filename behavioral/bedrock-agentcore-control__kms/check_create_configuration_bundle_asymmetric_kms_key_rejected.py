"""create-configuration-bundle-asymmetric-kms-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-bundle-asymmetric-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_COMPONENT = "routerSettings"
_PAYLOAD = {"fallbackTool": "search", "maxSteps": "4"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key(ctx, kms, spec: str) -> str:
    """An encryption key of ``spec``; its deletion is scheduled once every bundle is gone."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description=CHECK,
        Tags=[{"TagKey": "purpose", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        _teardown(
            lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return meta["Arn"]


def _gone(bac, bundle_id: str) -> None:
    """Delete the bundle, then read until it is reported missing."""
    try:
        bac.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            bac.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bundle {bundle_id!r} survives 120 s after its delete")
        time.sleep(2)


def _bundle(ctx, bac, name: str, key_arn: str) -> str:
    out = bac.create_configuration_bundle(
        bundleName=name,
        components={_COMPONENT: {"configuration": dict(_PAYLOAD)}},
        kmsKeyArn=key_arn,
        tags={"purpose": CHECK},
    )
    bundle_id = out["bundleId"]
    ctx.on_cleanup(lambda b=bundle_id: _gone(bac, b))
    return bundle_id


def _names(bac) -> set[str]:
    seen: set[str] = set()
    kwargs: dict = {"maxResults": 100}
    while True:
        page = bac.list_configuration_bundles(**kwargs)
        seen.update(b["bundleName"] for b in page["bundles"])
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


def _label(ctx, stem: str) -> str:
    raw = ctx.unique_name(stem).replace("-", "_")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:100]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationBundle accepts a symmetric customer managed key but refuses an RSA
    encryption key for the identical request, leaving no bundle of the refused name.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    symmetric_arn = _key(ctx, kms, "SYMMETRIC_DEFAULT")
    rsa_arn = _key(ctx, kms, "RSA_3072")
    spec = kms.describe_key(KeyId=rsa_arn)["KeyMetadata"]["KeySpec"]
    assert spec == "RSA_3072", f"the asymmetric key reports KeySpec {spec!r}"

    kept = _label(ctx, "symcfg")
    bundle_id = _bundle(ctx, bac, kept, symmetric_arn)
    read = bac.get_configuration_bundle(bundleId=bundle_id)
    assert read.get("kmsKeyArn") == symmetric_arn, (
        f"GetConfigurationBundle names key {read.get('kmsKeyArn')!r}, not the symmetric key"
    )
    payload = read["components"][_COMPONENT]["configuration"]
    assert payload == _PAYLOAD, f"component configuration reads back as {payload!r}"

    refused = _label(ctx, "rsacfg")
    try:
        made = _bundle(ctx, bac, refused, rsa_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"CreateConfigurationBundle accepted an RSA key and made {made!r}")
    assert got == ("ValidationException", "Only symmetric KMS keys are supported"), f"RSA key refusal was {got!r}"

    listed = _names(bac)
    assert kept in listed, f"ListConfigurationBundles omits the control bundle {kept!r}"
    assert refused not in listed, f"ListConfigurationBundles shows refused bundle {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
