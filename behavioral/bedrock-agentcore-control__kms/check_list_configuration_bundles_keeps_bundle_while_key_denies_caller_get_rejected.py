"""list-configuration-bundles-keeps-bundle-while-key-denies-caller-get-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundles-keeps-bundle-while-key-denies-caller-get-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT = "kms:EncryptionContext:aws:bedrock-agentcore:configurationBundleArn"


def _gone_ok(fn, *codes: str):
    """Cleanup calling ``fn``; only the listed not-found codes are taken as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _policy(account: str, *, locked_bundle: str | None = None) -> str:
    """Account-administered key; with ``locked_bundle`` the account may not unwrap that bundle's data."""
    root = f"arn:aws:iam::{account}:root"
    body = [{"Sid": "Administer", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"}]
    if locked_bundle:
        body.append({"Sid": "LockOneBundle", "Effect": "Deny", "Principal": {"AWS": root},
                     "Action": "kms:Decrypt", "Resource": "*",
                     "Condition": {"StringEquals": {_CONTEXT: locked_bundle}}})
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _drop_bundle(ac, bundle_id: str) -> None:
    """Delete the bundle, then read until it answers not-found."""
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
            raise AssertionError("the configuration bundle was still readable a minute after its delete")
        time.sleep(2)


def _summary(ac, bundle_id: str) -> dict | None:
    """The bundle's ListConfigurationBundles row, read across every page."""
    token = None
    while True:
        page = ac.list_configuration_bundles(**({"nextToken": token} if token else {}))
        for row in page["bundles"]:
            if row["bundleId"] == bundle_id:
                return row
        token = page.get("nextToken")
        if not token:
            return None


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While the key policy denies the caller Decrypt for one bundle, GetConfigurationBundle is refused
    but ListConfigurationBundles still returns the bundle, since listing needs no key; lifting the deny
    makes the same get return the components again.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    key = kms.create_key(
        Description="sim2real configuration bundle components key",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_gone_ok(lambda kid=key["KeyId"]: kms.schedule_key_deletion(
        KeyId=kid, PendingWindowInDays=7), "NotFoundException"))

    name = "s2r_" + "".join(c if c.isalnum() else "_" for c in ctx.unique_name("cbl"))[:60]
    description = "bundle whose components stay under a customer key"
    components = {"planner": {"configuration": {"systemPrompt": "Reply with the city name only."}}}
    made = ac.create_configuration_bundle(
        bundleName=name, description=description, components=components,
        kmsKeyArn=key["Arn"], tags={"sim2real": CHECK},
    )
    bundle_id, bundle_arn = made["bundleId"], made["bundleArn"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(ac, bid))

    control = ac.get_configuration_bundle(bundleId=bundle_id)
    assert (control["components"], control.get("kmsKeyArn")) == (components, key["Arn"]), (
        f"the readable bundle returned components {control['components']!r} "
        f"under key {control.get('kmsKeyArn')!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_policy(ctx.account, locked_bundle=bundle_arn))
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.put_key_policy(
        KeyId=kid, PolicyName="default", Policy=_policy(ctx.account)))

    # A key policy change reaches every KMS host within seconds; the get repeats until it is refused.
    got = None
    for attempt in range(10):
        try:
            ac.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(min(2 ** attempt, 8))
    assert got is not None, "GetConfigurationBundle kept answering after the key policy denied Decrypt"
    code, message = got
    # The KMS denial is graded up to the trailer the service appends from its own KMS call
    # (status, attempt count, request ids), which varies with that call's retries.
    expected = (
        "AccessDeniedException",
        "The caller does not have permission to use the KMS key: <key>. User: <caller> is not "
        "authorized to perform: kms:Decrypt on resource: <key> with an explicit deny in a "
        "resource-based policy",
    )
    stated = _masked(message.split(" (Service: ", 1)[0], key["Arn"], caller)
    assert (code, stated) == expected, (
        f"the denied get answered {(code, stated)!r}, expected {expected!r}"
    )

    row = _summary(ac, bundle_id)
    assert row is not None, "ListConfigurationBundles dropped the bundle while its key denies the caller"
    assert (row["bundleName"], row.get("description"), row["bundleArn"]) == (name, description, bundle_arn), (
        f"the listed row reads name {row['bundleName']!r} and description {row.get('description')!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_policy(ctx.account))
    after = None
    for attempt in range(10):
        try:
            after = ac.get_configuration_bundle(bundleId=bundle_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    assert (after["bundleId"], after["components"]) == (bundle_id, components), (
        f"after the deny was lifted the get returned components {after['components']!r}"
    )


def _masked(message: str, key_arn: str, caller: str) -> str:
    """The message with the key and the calling principal replaced by placeholders."""
    return message.replace(key_arn, "<key>").replace(caller, "<caller>")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
