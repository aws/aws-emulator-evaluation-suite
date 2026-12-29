"""update-prompt-to-key-denying-bedrock-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-prompt-to-key-denying-bedrock-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agent", "kms"]

_KMS_REFUSAL = (
    "You don't have access to the KMS key or the key can't be used. Check the status of the key "
    "and that the kms:GenerateDataKey permission is correctly configured in your key and role "
    "policies. Then retry your request."
)
_ORIGINAL = "Translate {{phrase}} into French."
_REVISED = "Translate {{phrase}} into Spanish."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _key_policy(account: str, region: str, deny_bedrock: bool) -> str:
    statements = [
        {
            "Sid": "AccountAdministers",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "kms:*",
            "Resource": "*",
        }
    ]
    if deny_bedrock:
        statements.append(
            {
                "Sid": "RefuseUseThroughBedrock",
                "Effect": "Deny",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringEquals": {"kms:ViaService": f"bedrock.{region}.amazonaws.com"}},
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _make_key(ctx, kms, deny_bedrock: bool) -> str:
    arn = kms.create_key(
        Description="sim2real prompt re-encryption key",
        Policy=_key_policy(ctx.account, ctx.region, deny_bedrock),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert re.fullmatch(rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", arn), (
        "CreateKey returned an ARN that is not a key ARN of this account and Region"
    )
    return arn


def _variants(text: str) -> list[dict]:
    return [
        {"name": "translate", "templateType": "TEXT", "templateConfiguration": {"text": {"text": text}}}
    ]


def _delete_prompt(agent, prompt_id: str) -> None:
    """Delete the prompt and wait until it reads absent, so its keys outlive it."""
    try:
        agent.delete_prompt(promptIdentifier=prompt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(30):
        try:
            agent.get_prompt(promptIdentifier=prompt_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the deleted prompt still reads back after 60 s")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePrompt moving a prompt onto a key whose policy denies Bedrock is refused with
    AccessDeniedException and leaves the prompt as it was; the same update to an allowing key lands.
    """
    kms = ctx.client("kms")
    agent = ctx.client("bedrock-agent")
    denying_key = _make_key(ctx, kms, deny_bedrock=True)
    allowing_key = _make_key(ctx, kms, deny_bedrock=False)

    name = ctx.unique_name("sim2real-kmsupd-")
    prompt_id = agent.create_prompt(
        name=name, variants=_variants(_ORIGINAL), defaultVariant="translate", tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda p=prompt_id: _delete_prompt(agent, p))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", prompt_id), (
        f"the prompt id is not 10 letters or digits ({len(prompt_id)} chars)"
    )

    code, message = _refusal(
        lambda: agent.update_prompt(
            promptIdentifier=prompt_id,
            name=name,
            customerEncryptionKeyArn=denying_key,
            variants=_variants(_REVISED),
            defaultVariant="translate",
        )
    )
    assert code == "AccessDeniedException", f"refusal code was {code!r}"
    assert message == _KMS_REFUSAL, f"refusal message was {message!r}"

    unchanged = agent.get_prompt(promptIdentifier=prompt_id)
    assert "customerEncryptionKeyArn" not in unchanged, (
        f"the refused update still set key {unchanged.get('customerEncryptionKeyArn')!r}"
    )
    kept = unchanged["variants"][0]["templateConfiguration"]["text"]["text"]
    assert kept == _ORIGINAL, f"the refused update still changed the template to {kept!r}"

    updated = agent.update_prompt(
        promptIdentifier=prompt_id,
        name=name,
        customerEncryptionKeyArn=allowing_key,
        variants=_variants(_REVISED),
        defaultVariant="translate",
    )
    assert updated["customerEncryptionKeyArn"] == allowing_key, (
        f"UpdatePrompt answered with key {updated.get('customerEncryptionKeyArn')!r}"
    )
    stored = agent.get_prompt(promptIdentifier=prompt_id)
    assert stored.get("customerEncryptionKeyArn") == allowing_key, (
        f"GetPrompt names key {stored.get('customerEncryptionKeyArn')!r} after the update"
    )
    text = stored["variants"][0]["templateConfiguration"]["text"]["text"]
    assert text == _REVISED, f"the accepted update stored template {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
