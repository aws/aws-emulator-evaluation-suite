"""descriptive-bot-builder-generation-settles-and-is-listed."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "descriptive-bot-builder-generation-settles-and-is-listed"
GROUP = "generative-build"
SERVICES = ["lexv2-models"]

_MODEL_ID = "amazon.nova-lite-v1:0"
_LOCALE = "en_US"
_GENERATION_WAIT_S = 900
_PROMPT = (
    "I want a bot to help customers order food (using item ID, quantity, size), check order "
    "status, and cancel an order. Use Order ID for indexing orders."
)
_ID_RE = re.compile(r"^[0-9a-zA-Z]{10}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error except ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, budget_s: float):
    """Return ``read()`` once ``done`` holds for it; raise when the budget or the check's time runs out."""
    deadline = time.monotonic() + budget_s
    left = ctx.time_left()
    if left is not None:
        deadline = min(deadline, time.monotonic() + max(30.0, left - 60.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not reach its terminal state within {budget_s:.0f}s: {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _bot_role(ctx, iam, model_arn: str) -> str:
    name = ctx.unique_name("sim2real-behav-lexgen-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    invoke = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "bedrock:InvokeModel",
            "Resource": model_arn,
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-builder-model", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-builder-model"), "NoSuchEntity"
    ))
    return arn


def _create_bot(ctx, lex, role_arn: str) -> str:
    """CreateBot, retried while IAM has not yet made the new role assumable by Lex."""
    name = ctx.unique_name("sim2real-behav-lexgen-")
    for attempt in range(10):
        try:
            bot_id = lex.create_bot(
                botName=name,
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        assert _ID_RE.match(bot_id), f"botId has the wrong form: {bot_id!r}"
        return bot_id
    raise AssertionError("CreateBot was never accepted")


def _delete_bot(ctx, lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def gone():
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"deleting bot {bot_id}", 300)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A descriptive bot builder generation started on an enabled locale echoes its ids and prompt,
    completes with no failure reasons, serves the generated locale definition, and is the locale's
    only listed generation.
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}"

    role_arn = _bot_role(ctx, iam, model_arn)
    bot_id = _create_bot(ctx, lex, role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_bot(ctx, lex, bot_id), "ResourceNotFoundException"))
    status = _poll(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                   lambda s: s in ("Available", "Failed"), "the new bot", 300)
    assert status == "Available", f"the new bot ended {status!r}"

    lex.create_bot_locale(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        nluIntentConfidenceThreshold=0.4,
        generativeAISettings={"buildtimeSettings": {"descriptiveBotBuilder": {
            "enabled": True, "bedrockModelSpecification": {"modelArn": model_arn},
        }}},
    )
    locale = _poll(ctx, lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
                   lambda d: d["botLocaleStatus"] in ("NotBuilt", "Failed"), "the new locale", 300)
    assert locale["botLocaleStatus"] == "NotBuilt", f"locale ended {locale['botLocaleStatus']!r}"

    before = lex.list_bot_resource_generations(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert before["generationSummaries"] == [], (
        f"a fresh locale already lists generations: {before['generationSummaries']!r}"
    )

    started = lex.start_bot_resource_generation(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, generationInputPrompt=_PROMPT
    )
    gen_id = started["generationId"]
    assert _ID_RE.match(gen_id), f"generationId has the wrong form: {gen_id!r}"
    echoed = (started["botId"], started["botVersion"], started["localeId"])
    assert echoed == (bot_id, "DRAFT", _LOCALE), f"start echoed {echoed!r}"
    assert started["generationStatus"] in ("InProgress", "Complete"), (
        f"a just-started generation reported {started['generationStatus']!r}"
    )

    final = _poll(
        ctx,
        lambda: lex.describe_bot_resource_generation(
            botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, generationId=gen_id),
        lambda d: d["generationStatus"] == "Complete",
        f"generation {gen_id}", _GENERATION_WAIT_S,
    )
    described = (final["botId"], final["botVersion"], final["localeId"], final["generationId"],
                 final["generationInputPrompt"])
    assert described == (bot_id, "DRAFT", _LOCALE, gen_id, _PROMPT), f"describe returned {described!r}"
    assert final["creationDateTime"] <= final["lastUpdatedDateTime"], (
        f"generation updated {final['lastUpdatedDateTime']!r} before it was created {final['creationDateTime']!r}"
    )

    assert not final.get("failureReasons"), f"a complete generation carries failures {final['failureReasons']!r}"
    body = requests.get(ctx.endpoint_url(final["generatedBotLocaleUrl"]), verify=ctx.http_verify, timeout=60)
    assert body.status_code == 200, f"the generated definition answered {body.status_code}: {body.text[:200]!r}"
    with zipfile.ZipFile(io.BytesIO(body.content)) as archive:
        names = archive.namelist()
    assert any(_LOCALE in n for n in names), f"the generated archive names no {_LOCALE} entry: {names!r}"

    listed = lex.list_bot_resource_generations(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    summaries = {s["generationId"]: s["generationStatus"] for s in listed["generationSummaries"]}
    assert summaries == {gen_id: "Complete"}, (
        f"the locale lists generations {summaries!r}, expected only the started one as 'Complete'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
