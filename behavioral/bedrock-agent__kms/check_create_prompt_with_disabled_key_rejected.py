"""create-prompt-with-disabled-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-prompt-with-disabled-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agent", "kms"]

_KMS_REFUSAL = (
    "You don't have access to the KMS key or the key can't be used. Check the status of the key "
    "and that the kms:GenerateDataKey permission is correctly configured in your key and role "
    "policies. Then retry your request."
)
_TEMPLATE = "Summarise {{topic}} in three short bullet points."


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


def _key_state(kms, key_arn: str, want: str) -> str:
    """Poll DescribeKey until the key reports ``want``; return the last state seen."""
    state = ""
    for _ in range(15):
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
        if state == want:
            return state
        time.sleep(2)
    return state


def _prompt_names(agent) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = agent.list_prompts(**({"nextToken": token} if token else {}))
        names.update(p["name"] for p in page["promptSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


def _key_arn_pattern(ctx) -> str:
    return rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"


def _await_listed(agent, name: str) -> None:
    """Poll ListPrompts until ``name`` appears, the control for the earlier absence read."""
    for _ in range(15):
        if name in _prompt_names(agent):
            return
        time.sleep(2)
    raise AssertionError("ListPrompts never listed the accepted prompt within 30 s")


def _delete_prompt(agent, prompt_id: str) -> None:
    """Delete the prompt and wait until it reads absent, so its key outlives it."""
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


def _delete_named(agent, name: str) -> None:
    """Delete every prompt called ``name``, so a wrongly accepted create cannot leak."""
    ids: list[str] = []
    token = None
    while True:
        page = agent.list_prompts(**({"nextToken": token} if token else {}))
        ids.extend(p["id"] for p in page["promptSummaries"] if p["name"] == name)
        token = page.get("nextToken")
        if not token:
            break
    for prompt_id in ids:
        _delete_prompt(agent, prompt_id)


def _create_once_key_usable(ctx, agent, **request) -> dict:
    """CreatePrompt, retried on AccessDeniedException while a re-enabled key becomes usable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return agent.create_prompt(**request)
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            if left is not None and left < delay + 30:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePrompt naming a disabled customer key is refused with AccessDeniedException and
    creates nothing; after EnableKey the identical request succeeds and the prompt reads back.
    """
    kms = ctx.client("kms")
    agent = ctx.client("bedrock-agent")

    key_arn = kms.create_key(
        Description="sim2real prompt key disabled before use",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert re.fullmatch(_key_arn_pattern(ctx), key_arn), (
        "CreateKey returned an ARN that is not a key ARN of this account and Region"
    )
    kms.disable_key(KeyId=key_arn)
    state = _key_state(kms, key_arn, "Disabled")
    assert state == "Disabled", f"the key reported {state!r} after DisableKey"

    name = ctx.unique_name("sim2real-kmsoff-")
    request = {
        "name": name,
        "customerEncryptionKeyArn": key_arn,
        "variants": [
            {
                "name": "brief",
                "templateType": "TEXT",
                "templateConfiguration": {"text": {"text": _TEMPLATE}},
            }
        ],
        "defaultVariant": "brief",
        "tags": {"sim2real": CHECK},
    }

    ctx.on_cleanup(lambda n=name: _delete_named(agent, n))
    code, message = _refusal(lambda: agent.create_prompt(**request))
    assert code == "AccessDeniedException", f"refusal code was {code!r}"
    assert message == _KMS_REFUSAL, f"refusal message was {message!r}"
    assert name not in _prompt_names(agent), "the refused CreatePrompt still left a prompt behind"

    kms.enable_key(KeyId=key_arn)
    state = _key_state(kms, key_arn, "Enabled")
    assert state == "Enabled", f"the key reported {state!r} after EnableKey"

    created = _create_once_key_usable(ctx, agent, **request)
    prompt_id = created["id"]
    ctx.on_cleanup(lambda p=prompt_id: _delete_prompt(agent, p))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", prompt_id), (
        f"the prompt id is not 10 letters or digits ({len(prompt_id)} chars)"
    )
    _await_listed(agent, name)

    stored = agent.get_prompt(promptIdentifier=prompt_id)
    assert stored["customerEncryptionKeyArn"] == key_arn, (
        f"GetPrompt names key {stored.get('customerEncryptionKeyArn')!r}"
    )
    text = stored["variants"][0]["templateConfiguration"]["text"]["text"]
    assert text == _TEMPLATE, f"stored template was {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
