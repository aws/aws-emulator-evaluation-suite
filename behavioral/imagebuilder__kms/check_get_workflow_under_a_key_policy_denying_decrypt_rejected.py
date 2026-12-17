"""get-workflow-under-a-key-policy-denying-decrypt-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-workflow-under-a-key-policy-denying-decrypt-rejected"
GROUP = "workflow-encryption"
SERVICES = ["imagebuilder", "kms"]

_STEPS = """
name: guarded-document
description: a single wait step whose text is stored encrypted
schemaVersion: 1.0

steps:
  - name: AwaitApproval
    action: WaitForAction
    onFailure: Abort
    timeoutSeconds: 300
""".strip()


def _undo(fn, *gone: str):
    """Cleanup wrapper: ``fn()`` must succeed unless it answers one of the ``gone`` codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _policy(partition: str, account: str, withheld: str | None) -> str:
    """Account-administered key policy; ``withheld`` names a workflow whose Decrypt is denied."""
    account_root = {"AWS": f"arn:{partition}:iam::{account}:root"}
    body = [{"Sid": "Admin", "Effect": "Allow", "Principal": account_root,
             "Action": "kms:*", "Resource": "*"}]
    if withheld:
        body.append({
            "Sid": "WithholdOneDocument", "Effect": "Deny", "Principal": account_root,
            "Action": "kms:Decrypt", "Resource": "*",
            "Condition": {"StringLike": {
                "kms:EncryptionContext:aws:imagebuilder:arn":
                    f"arn:{partition}:imagebuilder:*:{account}:workflow/*/{withheld}/*"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _schedule_key_deletion(kms, key: str) -> None:
    """Last step of cleanup: a 7-day deletion window; a key already pending is accepted."""
    try:
        kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _drop_workflow(ib, arn: str) -> None:
    """Delete one workflow build version, then poll until GetWorkflow reports it absent."""
    try:
        ib.delete_workflow(workflowBuildVersionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(45):
        try:
            ib.get_workflow(workflowBuildVersionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("workflow still present after its delete; the key is left in place")


def _new_workflow(ctx, ib, name: str, key: str) -> str:
    arn = ib.create_workflow(
        name=name, semanticVersion="2.1.0", type="TEST", data=_STEPS, kmsKeyId=key,
        clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["workflowBuildVersionArn"]
    ctx.on_cleanup(lambda a=arn: _drop_workflow(ib, a))
    return arn


def _document(ib, arn: str):
    """The decrypted document, or the (code, message) GetWorkflow refused with."""
    try:
        return ib.get_workflow(workflowBuildVersionArn=arn)["workflow"].get("data")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _until(probe, done, budget_s: float = 120.0):
    """Poll ``probe()`` until ``done(value)``; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _listed_names(ib, name: str) -> set[str]:
    names, token = set(), None
    while True:
        page = ib.list_workflows(filters=[{"name": "name", "values": [name]}],
                                 **({"nextToken": token} if token else {}))
        names |= {w["name"] for w in page["workflowVersionList"]}
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetWorkflow decrypts a customer-key workflow as the caller: a kms:Decrypt deny for one
    workflow's ARN refuses its read (InvalidParameterValueException) while a sibling stays
    readable, and lifting the deny restores the read.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/data-protection.html
    """
    ib, kms = ctx.client("imagebuilder"), ctx.client("kms")
    sibling = ctx.unique_name("sim2real-xsvc-wfpeer-").lower()
    withheld = ctx.unique_name("sim2real-xsvc-wfhide-").lower()

    key = kms.create_key(Description="sim2real workflow read key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key), (
        f"key ARN has an unexpected form: {key!r}")
    partition = key.split(":")[1]

    sibling_arn = _new_workflow(ctx, ib, sibling, key)
    withheld_arn = _new_workflow(ctx, ib, withheld, key)
    for arn in (sibling_arn, withheld_arn):
        got = _document(ib, arn)
        assert got == _STEPS, f"a fresh workflow under the key read back as {got!r}"

    kms.put_key_policy(KeyId=key, PolicyName="default",
                       Policy=_policy(partition, ctx.account, withheld))
    ctx.on_cleanup(_undo(lambda: kms.put_key_policy(
        KeyId=key, PolicyName="default", Policy=_policy(partition, ctx.account, None)),
        "NotFoundException"))
    # The deny reaches the read path eventually; poll until the read is refused.
    refused = _until(lambda: _document(ib, withheld_arn), lambda v: isinstance(v, tuple))
    assert refused == ("InvalidParameterValueException",
                       "The value supplied for parameter 'kmsKeyId' is not valid. "
                       "Unable to decrypt any data key"), (
        f"GetWorkflow under a Decrypt deny answered {refused!r}")

    still = _document(ib, sibling_arn)
    assert still == _STEPS, f"the sibling workflow outside the deny read back as {still!r}"
    listed = _until(lambda: _listed_names(ib, withheld), lambda v: bool(v))
    assert listed == {withheld}, f"ListWorkflows for the withheld name returned {sorted(listed)!r}"

    kms.put_key_policy(KeyId=key, PolicyName="default",
                       Policy=_policy(partition, ctx.account, None))
    back = _until(lambda: _document(ib, withheld_arn), lambda v: v == _STEPS)
    assert back == _STEPS, f"after the deny was lifted the workflow read back as {back!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
