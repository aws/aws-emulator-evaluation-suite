"""create-configuration-bundle-disabled-kms-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-bundle-disabled-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_COMPONENT = "agentPrompts"
_SETTINGS = {"systemPrompt": "Answer in one sentence.", "temperature": "0.2"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_state(kms, key_arn: str, want: str) -> str:
    """Poll DescribeKey until the key reports ``want``; raise if it never does."""
    deadline = time.monotonic() + 60
    while True:
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
        if state == want:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"key stayed {state!r}, never {want!r}")
        time.sleep(1)


def _drop_bundle(bac, bundle_id: str) -> None:
    """Delete the bundle and wait until GetConfigurationBundle no longer finds it."""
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
            raise AssertionError(f"bundle {bundle_id!r} still readable 120 s after delete")
        time.sleep(2)


def _make_bundle(ctx, bac, name: str, key_arn: str) -> str:
    made = bac.create_configuration_bundle(
        bundleName=name,
        components={_COMPONENT: {"configuration": dict(_SETTINGS)}},
        kmsKeyArn=key_arn,
        tags={"purpose": CHECK},
    )
    bundle_id = made["bundleId"]
    ctx.on_cleanup(lambda b=bundle_id: _drop_bundle(bac, b))
    return bundle_id


def _listed_names(bac) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"maxResults": 100}
    while True:
        page = bac.list_configuration_bundles(**kwargs)
        names.update(b["bundleName"] for b in page["bundles"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


def _new_key(ctx, kms) -> str:
    """A symmetric key whose scheduled deletion runs after every bundle using it is gone."""
    key = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Description=CHECK,
        Tags=[{"TagKey": "purpose", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return key["Arn"]


def _bundle_name(ctx, stem: str) -> str:
    raw = ctx.unique_name(stem).replace("-", "_")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:100]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationBundle encrypts components under an enabled customer managed key, but
    refuses the identical request naming a disabled key with ValidationException and creates nothing.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    enabled_arn = _new_key(ctx, kms)
    disabled_arn = _new_key(ctx, kms)
    kms.disable_key(KeyId=disabled_arn)
    _key_state(kms, disabled_arn, "Disabled")

    control_name = _bundle_name(ctx, "cfgok")
    bundle_id = _make_bundle(ctx, bac, control_name, enabled_arn)
    read = bac.get_configuration_bundle(bundleId=bundle_id)
    assert read["bundleName"] == control_name, f"bundle reads back as {read['bundleName']!r}"
    assert read.get("kmsKeyArn") == enabled_arn, (
        f"GetConfigurationBundle kmsKeyArn is {read.get('kmsKeyArn')!r}, not the enabled key"
    )
    settings = read["components"][_COMPONENT]["configuration"]
    assert settings == _SETTINGS, f"component configuration decrypted to {settings!r}"

    refused_name = _bundle_name(ctx, "cfgoff")
    try:
        accepted = _make_bundle(ctx, bac, refused_name, disabled_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"CreateConfigurationBundle accepted a disabled key: {accepted!r}")
    assert got == ("ValidationException", "The specified KMS key is in an invalid state"), (
        f"disabled key refusal was {got!r}"
    )
    listed = _listed_names(bac)
    assert control_name in listed, f"ListConfigurationBundles omits the control {control_name!r}"
    assert refused_name not in listed, f"ListConfigurationBundles shows refused {refused_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
