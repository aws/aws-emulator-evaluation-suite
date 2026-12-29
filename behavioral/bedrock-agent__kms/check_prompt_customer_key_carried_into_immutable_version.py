"""prompt-customer-key-carried-into-immutable-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-customer-key-carried-into-immutable-version"
GROUP = "encryption"
SERVICES = ["bedrock-agent", "kms"]

_FIRST = "Classify the sentiment of {{review}} as positive or negative."
_SECOND = "Classify the sentiment of {{review}} as positive, neutral or negative."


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


def _variants(text: str) -> list[dict]:
    return [
        {
            "name": "sentiment",
            "templateType": "TEXT",
            "templateConfiguration": {
                "text": {"text": text, "inputVariables": [{"name": "review"}]}
            },
        }
    ]


def _template(prompt: dict) -> str:
    return prompt["variants"][0]["templateConfiguration"]["text"]["text"]


def _delete_prompt(agent, prompt_id: str) -> None:
    """Delete the prompt with its versions and wait until it reads absent, so its key outlives it."""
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A prompt created under a customer key reads back naming that key and its template, and its
    version keeps that key and template after the draft moves to a second customer key and new text.
    """
    kms = ctx.client("kms")
    agent = ctx.client("bedrock-agent")

    keys = []
    for label in ("first", "second"):
        arn = kms.create_key(
            Description=f"sim2real prompt key ({label})",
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
        keys.append(arn)
    first_key, second_key = keys

    name = ctx.unique_name("sim2real-kmsver-")
    created = agent.create_prompt(
        name=name,
        customerEncryptionKeyArn=first_key,
        variants=_variants(_FIRST),
        defaultVariant="sentiment",
        tags={"sim2real": CHECK},
    )
    prompt_id = created["id"]
    ctx.on_cleanup(lambda p=prompt_id: _delete_prompt(agent, p))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", prompt_id), (
        f"the prompt id is not 10 letters or digits ({len(prompt_id)} chars)"
    )
    assert created["version"] == "DRAFT", f"CreatePrompt answered version {created['version']!r}"

    draft = agent.get_prompt(promptIdentifier=prompt_id)
    assert draft.get("customerEncryptionKeyArn") == first_key, (
        f"the draft names key {draft.get('customerEncryptionKeyArn')!r}"
    )
    assert _template(draft) == _FIRST, f"the draft template read back as {_template(draft)!r}"

    version = agent.create_prompt_version(promptIdentifier=prompt_id)["version"]
    assert version == "1", f"the first prompt version was numbered {version!r}"

    agent.update_prompt(
        promptIdentifier=prompt_id,
        name=name,
        customerEncryptionKeyArn=second_key,
        variants=_variants(_SECOND),
        defaultVariant="sentiment",
    )

    pinned = agent.get_prompt(promptIdentifier=prompt_id, promptVersion=version)
    assert pinned.get("customerEncryptionKeyArn") == first_key, (
        f"version {version} names key {pinned.get('customerEncryptionKeyArn')!r} after the draft moved"
    )
    assert _template(pinned) == _FIRST, f"version {version} template became {_template(pinned)!r}"

    moved = agent.get_prompt(promptIdentifier=prompt_id)
    assert moved.get("customerEncryptionKeyArn") == second_key, (
        f"the updated draft names key {moved.get('customerEncryptionKeyArn')!r}"
    )
    assert _template(moved) == _SECOND, f"the updated draft template was {_template(moved)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
