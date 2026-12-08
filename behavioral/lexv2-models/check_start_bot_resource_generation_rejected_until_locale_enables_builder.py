"""start-bot-resource-generation-rejected-until-locale-enables-builder."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-bot-resource-generation-rejected-until-locale-enables-builder"
GROUP = "generative-build"
SERVICES = ["lexv2-models"]

_BUILDER_MODEL = "amazon.nova-lite-v1:0"
_LOCALE = "en_GB"
_GENERATION_WAIT_S = 45
_REQUEST = (
    "We are a bicycle repair shop. I want a bot that helps customers book a repair appointment "
    "(using bike type, repair type and preferred date), check the status of a repair by its ticket "
    "number, and cancel an appointment. Use the ticket number for indexing repairs."
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wait_for(ctx, read, settled, label: str, budget_s: float):
    """Poll ``read()`` until ``settled`` holds, bounded by ``budget_s`` and the check's remaining time."""
    stop = time.monotonic() + budget_s
    left = ctx.time_left()
    if left is not None:
        stop = min(stop, time.monotonic() + max(30.0, left - 60.0))
    pause = 1.0
    while True:
        seen = read()
        if settled(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still unsettled within {budget_s:.0f}s: {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _runtime_role(ctx, iam, model_arn: str) -> str:
    role = ctx.unique_name("sim2real-behav-lexgate-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn,
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="builder-model", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="builder-model"), "NoSuchEntity"))
    return arn


def _new_bot(ctx, lex, role_arn: str) -> str:
    """CreateBot, retried while the new role has not yet propagated to Lex."""
    bot_name = ctx.unique_name("sim2real-behav-lexgate-")
    for attempt in range(10):
        try:
            return lex.create_bot(botName=bot_name, roleArn=role_arn,
                                  dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=180,
                                  botTags={"sim2real": CHECK})["botId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("CreateBot never accepted the role")


def _check_id(value: str, what: str) -> str:
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", value), f"{what} has the wrong form: {value!r}"
    return value


def _remove_bot(ctx, lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def absent():
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(ctx, absent, bool, f"bot {bot_id} deletion", 300)


def _settle_generation(ctx, lex, bot_id: str, generation: str) -> None:
    """Teardown precondition: let the accepted generation finish, either way, before its bot goes."""
    _wait_for(ctx, lambda: lex.describe_bot_resource_generation(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, generationId=generation)["generationStatus"],
        lambda s: s in ("Complete", "Failed"), f"generation {generation}", _GENERATION_WAIT_S)


def _locale_status(lex, bot_id: str) -> str:
    return lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBotResourceGeneration is refused on a locale whose descriptive bot builder is off and
    records nothing; once UpdateBotLocale enables the builder, the identical request is accepted
    and is listed as the locale's only generation.
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_BUILDER_MODEL}"

    role_arn = _runtime_role(ctx, iam, model_arn)
    bot_id = _check_id(_new_bot(ctx, lex, role_arn), "botId")
    ctx.on_cleanup(_teardown(lambda: _remove_bot(ctx, lex, bot_id), "ResourceNotFoundException"))
    bot_status = _wait_for(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                           lambda s: s in ("Available", "Failed"), "bot creation", 300)
    assert bot_status == "Available", f"the bot ended {bot_status!r}"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.5)
    plain = _wait_for(ctx, lambda: _locale_status(lex, bot_id),
                      lambda s: s in ("NotBuilt", "Failed"), "locale creation", 300)
    assert plain == "NotBuilt", f"the locale ended {plain!r}"

    def start():
        return lex.start_bot_resource_generation(
            botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, generationInputPrompt=_REQUEST)

    got = _refusal(start)
    expected = (
        "ValidationException",
        f"descriptive-bot-builder is not enabled within the bot locale {_LOCALE}. "
        "Please enable it and try again.",
    )
    assert got == expected, f"the refusal was {got!r}, expected {expected!r}"
    listed = lex.list_bot_resource_generations(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert listed["generationSummaries"] == [], (
        f"a refused start left generations behind: {listed['generationSummaries']!r}"
    )

    lex.update_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.5,
        generativeAISettings={"buildtimeSettings": {"descriptiveBotBuilder": {
            "enabled": True, "bedrockModelSpecification": {"modelArn": model_arn},
        }}},
    )
    enabled = _wait_for(ctx, lambda: _locale_status(lex, bot_id),
                        lambda s: s in ("NotBuilt", "Failed"), "locale update", 300)
    assert enabled == "NotBuilt", f"the updated locale ended {enabled!r}"
    settings = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    builder = settings["generativeAISettings"]["buildtimeSettings"]["descriptiveBotBuilder"]
    assert builder == {"enabled": True, "bedrockModelSpecification": {"modelArn": model_arn}}, (
        f"the locale reports builder settings {builder!r}"
    )

    accepted = start()
    generation = _check_id(accepted["generationId"], "generationId")
    ctx.on_cleanup(lambda: _settle_generation(ctx, lex, bot_id, generation))
    echoed = (accepted["botId"], accepted["botVersion"], accepted["localeId"])
    assert echoed == (bot_id, "DRAFT", _LOCALE), f"the accepted start echoed {echoed!r}"
    described = lex.describe_bot_resource_generation(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, generationId=generation)
    assert (described["generationId"], described["localeId"], described["generationInputPrompt"]) == (
        generation, _LOCALE, _REQUEST), f"the accepted generation describes as {described!r}"
    after = lex.list_bot_resource_generations(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    listed_ids = [s["generationId"] for s in after["generationSummaries"]]
    assert listed_ids == [generation], (
        f"the locale lists {len(listed_ids)} generation(s), expected only the accepted one"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
