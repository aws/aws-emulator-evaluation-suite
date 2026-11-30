"""lex-code-hook-function-follows-the-bot-alias."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lex-code-hook-function-follows-the-bot-alias"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_SLOT = "Roast"
_INTENT = "BrewOrder"

# Each function answers with its own marker and the alias Lex says it invoked it through.
_HANDLER = """
import json

def handler(event, context):
    intent = event["sessionState"]["intent"]
    intent["state"] = "Fulfilled"
    report = {"marker": "@MARKER@", "alias": event["bot"].get("aliasId"),
              "version": event["bot"].get("version")}
    return {
        "sessionState": {"dialogAction": {"type": "Close"}, "intent": intent},
        "messages": [{"contentType": "PlainText", "content": json.dumps(report)}],
    }
"""


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": service},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(20.0, min(cap, left - 90.0))


def _poll(ctx, read, done, what: str, cap: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read was {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 20.0) -> None:
    """Delete ``name`` until consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(1)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str, marker: str) -> str:
    """A function answering with ``marker``; its role carries no policy, as it calls nothing."""
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _zip(_HANDLER.replace("@MARKER@", marker))
    deadline = time.monotonic() + _budget(ctx, 90)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": code},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    _poll(
        ctx,
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s != "Pending",
        "the function to leave Pending",
        120,
    )
    return arn


def _delete_bot(lex, bot_id: str) -> None:
    """Delete the bot and wait until it is gone, so its role outlives it."""
    settle = time.monotonic() + 60
    # DeleteBot is refused while a build or a version is still being made.
    while time.monotonic() < settle:
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("Creating", "Versioning", "Updating"):
            break
        time.sleep(2)
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 40
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bot still present 40s after DeleteBot")
        time.sleep(2)


def _bot(ctx, iam, lex) -> str:
    role = ctx.unique_name("sim2real-xsvc-lexrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust("lexv2.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _delete_bot(lex, bot_id))
    status = _poll(
        ctx,
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        "the bot to leave Creating",
        120,
    )
    assert status == "Available", f"bot settled at {status!r}, expected 'Available'"
    return bot_id


def _build_locale(ctx, lex, bot_id: str) -> None:
    """A roast slot type whose synonyms resolve to their value, and an intent fulfilled by code."""
    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.40
    )
    _poll(
        ctx,
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
            "botLocaleStatus"
        ],
        lambda s: s != "Creating",
        "the locale to leave Creating",
        120,
    )
    type_id = lex.create_slot_type(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        slotTypeName="RoastLevel",
        slotTypeValues=[
            {"sampleValue": {"value": "dark"}, "synonyms": [{"value": "bold"}]},
            {"sampleValue": {"value": "light"}, "synonyms": [{"value": "mild"}]},
        ],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"},
    )["slotTypeId"]
    utterances = [
        {"utterance": "I would like a {Roast} roast coffee"},
        {"utterance": "brew me a {Roast} roast"},
    ]
    intent_id = lex.create_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentName=_INTENT,
        sampleUtterances=utterances,
    )["intentId"]
    slot_id = lex.create_slot(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentId=intent_id,
        slotName=_SLOT,
        slotTypeId=type_id,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": "Which roast?"}}}],
                "maxRetries": 1,
            },
        },
    )["slotId"]
    lex.update_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentId=intent_id,
        intentName=_INTENT,
        sampleUtterances=utterances,
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
        fulfillmentCodeHook={"enabled": True},
    )
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    locale = _poll(
        ctx,
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
        lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
        "the locale build to finish",
        600,
    )
    assert locale["botLocaleStatus"] == "Built", (
        f"locale build ended {locale['botLocaleStatus']!r}, expected 'Built': "
        f"{locale.get('failureReasons')!r}"
    )


def _version_status(lex, bot_id: str, version: str) -> str:
    """The version's status; a version just created may not be readable yet."""
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "absent"
        raise


def _recognize(ctx, rt, bot_id: str, alias_id: str, text: str) -> dict:
    """RecognizeText in a fresh session; Lex may refuse until the invoke permission is live."""
    deadline = time.monotonic() + _budget(ctx, 60)
    for attempt in range(8):
        try:
            return rt.recognize_text(
                botId=bot_id,
                botAliasId=alias_id,
                localeId=_LOCALE,
                sessionId=ctx.unique_name("s"),
                text=text,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyFailedException":
                raise
            if attempt == 7 or time.monotonic() > deadline:
                raise
            time.sleep(min(2**attempt, 8))
    raise AssertionError("unreachable")


def _version(ctx, lex, bot_id: str) -> str:
    version = lex.create_bot_version(
        botId=bot_id,
        botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}},
    )["botVersion"]
    status = _poll(
        ctx,
        lambda: _version_status(lex, bot_id, version),
        lambda s: s not in ("absent", "Creating", "Versioning"),
        "the bot version to finish",
        300,
    )
    assert status == "Available", f"bot version {version!r} settled at {status!r}"
    return version


def _hook(fn_arn: str) -> dict:
    return {
        _LOCALE: {
            "enabled": True,
            "codeHookSpecification": {
                "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}
            },
        }
    }


def _alias_ready(ctx, lex, bot_id: str, alias_id: str) -> dict:
    return _poll(
        ctx,
        lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
        lambda d: d["botAliasStatus"] == "Available",
        "the alias to become Available",
        120,
    )


def _answer(ctx, rt, bot_id: str, alias_id: str) -> dict:
    answer = _recognize(ctx, rt, bot_id, alias_id, "brew me a bold roast")
    state = answer["sessionState"]["intent"]
    assert state["name"] == _INTENT and state["state"] == "Fulfilled", (
        f"intent was {state.get('name')!r}/{state.get('state')!r}, expected {_INTENT!r}/'Fulfilled'"
    )
    messages = answer.get("messages") or []
    assert len(messages) == 1, f"expected the one message a function returned, got {messages!r}"
    return json.loads(messages[0]["content"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The function behind an intent's code hook comes from the bot alias, not the intent: two
    aliases of one version invoke different functions, and repointing an alias switches it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    lex, rt = ctx.client("lexv2-models"), ctx.client("lexv2-runtime")

    role = ctx.unique_name("sim2real-xsvc-fnrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    north = _function(ctx, lam, logs, role_arn, "north")
    south = _function(ctx, lam, logs, role_arn, "south")
    bot_id = _bot(ctx, iam, lex)
    _build_locale(ctx, lex, bot_id)
    version = _version(ctx, lex, bot_id)

    first = lex.create_bot_alias(
        botId=bot_id,
        botAliasName=ctx.unique_name("sim2real-xsvc-alias-"),
        botVersion=version,
        botAliasLocaleSettings=_hook(north),
        tags={"sim2real": CHECK},
    )["botAliasId"]
    second = lex.create_bot_alias(
        botId=bot_id,
        botAliasName=ctx.unique_name("sim2real-xsvc-alias-"),
        botVersion=version,
        botAliasLocaleSettings=_hook(south),
        tags={"sim2real": CHECK},
    )["botAliasId"]
    first_name = _alias_ready(ctx, lex, bot_id, first)["botAliasName"]
    _alias_ready(ctx, lex, bot_id, second)
    for arn in (north, south):
        lam.add_permission(
            FunctionName=arn,
            StatementId="lex-bot-aliases",
            Action="lambda:InvokeFunction",
            Principal="lexv2.amazonaws.com",
            SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/*",
        )

    intent = next(
        i
        for i in lex.list_intents(botId=bot_id, botVersion=version, localeId=_LOCALE)[
            "intentSummaries"
        ]
        if i["intentName"] == _INTENT
    )
    described = lex.describe_intent(
        botId=bot_id, botVersion=version, localeId=_LOCALE, intentId=intent["intentId"]
    )
    named = [arn for arn in (north, south) if arn in json.dumps(described, default=str)]
    assert named == [], f"the intent itself names function(s) {len(named)}; it should name none"

    got = _answer(ctx, rt, bot_id, first)
    assert (got["marker"], got["alias"], got["version"]) == ("north", first, version), (
        f"first alias invoked {got['marker']!r} reporting alias match {got['alias'] == first} "
        f"and version {got['version']!r}; expected 'north' for version {version!r}"
    )
    got = _answer(ctx, rt, bot_id, second)
    assert (got["marker"], got["alias"]) == ("south", second), (
        f"second alias invoked {got['marker']!r} reporting alias match {got['alias'] == second}; "
        "expected 'south'"
    )

    lex.update_bot_alias(
        botId=bot_id,
        botAliasId=first,
        botAliasName=first_name,
        botVersion=version,
        botAliasLocaleSettings=_hook(south),
    )
    settled = _alias_ready(ctx, lex, bot_id, first)
    hooked = settled["botAliasLocaleSettings"][_LOCALE]["codeHookSpecification"]
    assert hooked["lambdaCodeHook"]["lambdaARN"] == south, "the first alias did not take the update"
    got = _poll(
        ctx,
        lambda: _answer(ctx, rt, bot_id, first),
        lambda g: g["marker"] == "south",
        "the repointed alias to invoke the other function",
        60,
    )
    assert got["alias"] == first, "the repointed alias's invocation reported another alias"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
