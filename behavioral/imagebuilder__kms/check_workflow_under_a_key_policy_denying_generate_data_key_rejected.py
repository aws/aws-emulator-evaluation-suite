"""workflow-under-a-key-policy-denying-generate-data-key-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workflow-under-a-key-policy-denying-generate-data-key-rejected"
GROUP = "workflow-encryption"
SERVICES = ["imagebuilder", "kms"]

_DOCUMENT = """
name: sealed-test-stage
description: one pause step encrypted under a customer key
schemaVersion: 1.0

steps:
  - name: HoldForSignal
    action: WaitForAction
    onFailure: Abort
    timeoutSeconds: 120
""".strip()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_policy(partition: str, account: str, sealed_name: str | None) -> str:
    """Root administers the key; with ``sealed_name`` set, data keys for that workflow are denied."""
    root = f"arn:{partition}:iam::{account}:root"
    statements = [{"Sid": "AccountAdministers", "Effect": "Allow",
                   "Principal": {"AWS": root}, "Action": "kms:*", "Resource": "*"}]
    if sealed_name:
        statements.append({
            "Sid": "NoDataKeyForOneWorkflow", "Effect": "Deny",
            "Principal": {"AWS": root}, "Action": "kms:GenerateDataKey", "Resource": "*",
            "Condition": {"StringLike": {
                "kms:EncryptionContext:aws:imagebuilder:arn":
                    f"arn:{partition}:imagebuilder:*:{account}:workflow/*/{sealed_name}/*"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_workflow(ib, arn: str, budget_s: float = 90.0) -> None:
    """Delete the workflow and wait until a read no longer finds it, before the key goes."""
    try:
        ib.delete_workflow(workflowBuildVersionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ib.get_workflow(workflowBuildVersionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still readable {budget_s}s after its delete")
        time.sleep(2)


def _create(ctx, ib, name: str, key_arn: str) -> str:
    """Create a TEST workflow under ``key_arn`` and register its delete."""
    arn = ib.create_workflow(
        name=name, semanticVersion="1.0.0", type="TEST", data=_DOCUMENT, kmsKeyId=key_arn,
        clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["workflowBuildVersionArn"]
    ctx.on_cleanup(lambda a=arn: _delete_workflow(ib, a))
    return arn


def _refusal(ctx, ib, name: str, key_arn: str) -> tuple[str, str]:
    """(code, message) of a CreateWorkflow expected to be refused; a success raises."""
    try:
        arn = _create(ctx, ib, name, key_arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"workflow {name!r} was created under the denying key policy: {arn!r}")


def _readable(ib, arn: str) -> dict:
    return ib.get_workflow(workflowBuildVersionArn=arn)["workflow"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateWorkflow under a customer key needs a data key for the caller: a key policy denying
    GenerateDataKey for one workflow's ARN refuses that workflow (InvalidParameterValueException)
    while a sibling name is created, and the same create succeeds once the deny is lifted.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/data-protection.html
    """
    ib, kms = ctx.client("imagebuilder"), ctx.client("kms")
    open_name = ctx.unique_name("sim2real-xsvc-wfopen-").lower()
    sealed_name = ctx.unique_name("sim2real-xsvc-wfsealed-").lower()

    created = kms.create_key(
        Description="sim2real workflow encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = created["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"key ARN has an unexpected form: {key_arn!r}"
    partition = key_arn.split(":")[1]
    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_policy(partition, ctx.account, sealed_name))

    # Positive control: the same key and document under a name the deny does not match.
    open_arn = _create(ctx, ib, open_name, key_arn)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
        rf":workflow/test/{re.escape(open_name)}/1\.0\.0/1", open_arn,
    ), f"workflow build version ARN has an unexpected form: {open_arn!r}"
    stored = _readable(ib, open_arn)
    assert stored.get("kmsKeyId") == key_arn, (
        f"the control workflow names key {stored.get('kmsKeyId')!r}, expected the one it was sent")
    assert stored.get("data") == _DOCUMENT, (
        f"the control workflow document did not decrypt to what was sent: {stored.get('data')!r}")

    code, message = _refusal(ctx, ib, sealed_name, key_arn)
    assert code == "InvalidParameterValueException", (
        f"CreateWorkflow under the denying key policy answered {(code, message)!r}")
    noun = "Master"
    expected = ("The value supplied for parameter 'kmsKeyId' is not valid. "
                f"{noun} Key {key_arn} unable to generate data key")
    assert message == expected, (
        f"the refusal message {message!r} does not read {expected!r}")

    sealed_arn = open_arn.replace(f"/{open_name}/", f"/{sealed_name}/")
    try:
        ghost = _readable(ib, sealed_arn)
    except ClientError as exc:
        missing = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused workflow is readable: {ghost!r}")
    assert missing == "ResourceNotFoundException", (
        f"reading the refused workflow gave {missing!r}, expected ResourceNotFoundException")

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_policy(partition, ctx.account, None))
    # A key policy change takes effect eventually; retry only the refusal it lifts.
    for attempt in range(10):
        try:
            arn = _create(ctx, ib, sealed_name, key_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    assert arn == sealed_arn, f"the restored create returned {arn!r}, expected {sealed_arn!r}"
    restored = _readable(ib, arn)
    assert restored.get("kmsKeyId") == key_arn and restored.get("data") == _DOCUMENT, (
        f"the workflow created after the deny was lifted reads back as {restored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
