"""lex-disabled-elicitation-code-hook-skips-the-function."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lex-disabled-elicitation-code-hook-skips-the-function"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BrewOrder"

# The function appends each invocation's source and label to a session attribute and hands
# the next step back to Lex, so the session itself records every time Lex called it.
_HANDLER = """
def handler(event, context):
    state = event["sessionState"]
    attrs = state.get("sessionAttributes") or {}
    entry = "%s:%s" % (event.get("invocationSource"), event.get("invocationLabel") or "-")
    attrs["trace"] = (attrs["trace"] + "," + entry) if attrs.get("trace") else entry
    intent = state["intent"]
    if event.get("invocationSource") == "FulfillmentCodeHook":
        intent["state"] = "Fulfilled"
        action = {"type": "Close"}
    else:
        action = {"type": "Delegate"}
    return {"sessionState": {"dialogAction": action, "intent": intent, "sessionAttributes": attrs}}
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


def _function(ctx, lam, logs, role_arn: str) -> str:
    """A function under a role with no policy: it calls nothing."""
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _zip(_HANDLER)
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


def _slot(
    lex, bot_id: str, intent_id: str, name: str, values: list, label: str, invoke: bool
) -> str:
    type_id = lex.create_slot_type(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        slotTypeName=f"{name}Choice",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in values],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"},
    )["slotTypeId"]
    return lex.create_slot(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentId=intent_id,
        slotName=name,
        slotTypeId=type_id,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": f"Which {name}?"}}}],
                "maxRetries": 2,
            },
            "slotCaptureSetting": {
                "elicitationCodeHook": {
                    "enableCodeHookInvocation": invoke,
                    "invocationLabel": label,
                },
            },
        },
    )["slotId"]


def _build_locale(ctx, lex, bot_id: str) -> None:
    """Two required slots whose re-elicitation code hooks differ only in being enabled."""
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
    utterances = [{"utterance": "I would like a coffee"}, {"utterance": "brew me a coffee"}]
    intent_id = lex.create_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentName=_INTENT,
        sampleUtterances=utterances,
    )["intentId"]
    roast = _slot(lex, bot_id, intent_id, "Roast", ["dark", "light"], "RoastRetry", True)
    size = _slot(lex, bot_id, intent_id, "Size", ["small", "large"], "SizeRetry", False)
    lex.update_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentId=intent_id,
        intentName=_INTENT,
        sampleUtterances=utterances,
        slotPriorities=[{"priority": 1, "slotId": roast}, {"priority": 2, "slotId": size}],
        dialogCodeHook={"enabled": True},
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


def _open(ctx, rt, bot_id: str, alias_id: str) -> tuple[str, dict]:
    """The first turn in a fresh session; Lex may refuse until the invoke permission is live."""
    deadline = time.monotonic() + _budget(ctx, 60)
    for attempt in range(8):
        session = ctx.unique_name("s")
        try:
            return session, rt.recognize_text(
                botId=bot_id,
                botAliasId=alias_id,
                localeId=_LOCALE,
                sessionId=session,
                text="I would like a coffee",
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyFailedException":
                raise
            if attempt == 7 or time.monotonic() > deadline:
                raise
            time.sleep(min(2**attempt, 8))
    raise AssertionError("unreachable")


def _trace(answer: dict) -> list:
    raw = (answer["sessionState"].get("sessionAttributes") or {}).get("trace", "")
    return raw.split(",") if raw else []


def _eliciting(answer: dict) -> str:
    return answer["sessionState"]["dialogAction"].get("slotToElicit")


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A slot whose elicitationCodeHook has enableCodeHookInvocation false is re-elicited without
    invoking the function, while the same function runs for a sibling slot whose hook is enabled.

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
    fn_arn = _function(ctx, lam, logs, role_arn)
    bot_id = _bot(ctx, iam, lex)
    _build_locale(ctx, lex, bot_id)
    version = _version(ctx, lex, bot_id)
    alias_id = lex.create_bot_alias(
        botId=bot_id,
        botAliasName=ctx.unique_name("sim2real-xsvc-alias-"),
        botVersion=version,
        botAliasLocaleSettings=_hook(fn_arn),
        tags={"sim2real": CHECK},
    )["botAliasId"]
    _alias_ready(ctx, lex, bot_id, alias_id)
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="lex-alias-invoke",
        Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )

    session, answer = _open(ctx, rt, bot_id, alias_id)

    def say(text: str) -> dict:
        return rt.recognize_text(
            botId=bot_id, botAliasId=alias_id, localeId=_LOCALE, sessionId=session, text=text
        )

    assert _eliciting(answer) == "Roast", f"first turn elicited {_eliciting(answer)!r}"
    before = _trace(answer)
    answer = say("purple elephant")
    retried = _trace(answer)[len(before) :]
    assert _eliciting(answer) == "Roast", (
        f"an unmatched roast was followed by eliciting {_eliciting(answer)!r}, expected 'Roast'"
    )
    assert "DialogCodeHook:RoastRetry" in retried, (
        f"the enabled re-elicitation hook did not invoke the function; new entries {retried!r}"
    )

    answer = say("dark")
    assert _eliciting(answer) == "Size", f"after a roast Lex elicited {_eliciting(answer)!r}"
    before = _trace(answer)
    answer = say("purple elephant")
    retried = _trace(answer)[len(before) :]
    assert _eliciting(answer) == "Size", (
        f"an unmatched size was followed by eliciting {_eliciting(answer)!r}, expected 'Size'"
    )
    assert not any(e.endswith(":SizeRetry") for e in retried), (
        f"the disabled re-elicitation hook still invoked the function: {retried!r}"
    )

    answer = say("large")
    intent = answer["sessionState"]["intent"]
    assert intent["state"] == "Fulfilled", f"the order ended {intent['state']!r}, not Fulfilled"
    assert _trace(answer)[-1] == "FulfillmentCodeHook:-", (
        f"the last function invocation was {_trace(answer)[-1:]!r}, expected the fulfillment hook"
    )
    sizes = intent["slots"]["Size"]["value"]
    assert sizes["interpretedValue"] == "large", f"Size resolved to {sizes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
