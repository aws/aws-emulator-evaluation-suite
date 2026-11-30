"""dialog-hook-receives-ambiguous-time-as-resolved-values."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-receives-ambiguous-time-as-resolved-values"
GROUP = "code-hooks"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_SLOT = "callTime"

# The hook reports the slots it was handed in a session attribute and asks Lex to elicit any slot
# that carries no interpreted value, so the answer to the caller shows what Lambda received.
_HOOK_SOURCE = """
import json


def handler(event, context):
    state = event.get("sessionState") or {}
    intent = state.get("intent") or {}
    slots = intent.get("slots") or {}
    seen = {"source": event.get("invocationSource"), "slots": slots}
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["hookSaw"] = json.dumps(seen, sort_keys=True)
    kept = {}
    for name, slot in slots.items():
        value = (slot or {}).get("value") or {}
        kept[name] = slot if value.get("interpretedValue") else None
    return {
        "sessionState": {
            "dialogAction": {"type": "Delegate"},
            "intent": {"name": intent.get("name"), "slots": kept, "state": "InProgress"},
            "sessionAttributes": attrs,
        }
    }
"""


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _left(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, never under a 20 s floor."""
    return max(20.0, min(cap, _time_left(ctx) - 90.0))


def _poll(read, ready, budget_s: float, what: str):
    """Read until ``ready(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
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


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(
                lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException"
            )()
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _role(ctx, iam, service: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _hook_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HOOK_SOURCE)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str) -> str:
    """Create the hook function, retrying while its new role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _hook_zip()
    deadline = time.monotonic() + _left(ctx, 90.0)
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
            if (
                exc.response["Error"]["Code"] != "InvalidParameterValueException"
                or attempt == 9
                or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    _poll(
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active",
        _left(ctx, 90.0),
        "function Active",
    )
    return arn


def _delete_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until DescribeBot no longer finds it."""
    _teardown(
        lambda: lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
        "ResourceNotFoundException",
    )()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bot still {status!r} {budget_s:.0f}s after DeleteBot")
        time.sleep(2)


def _bot(ctx, lex, role_arn: str) -> str:
    """Create a bot under the given role, retrying while the role is not yet usable."""
    deadline = time.monotonic() + _left(ctx, 90.0)
    for attempt in range(10):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-bot-"),
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if (
                exc.response["Error"]["Code"] != "ValidationException"
                or attempt == 9
                or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(lambda b=bot_id: _delete_bot(lex, b, 50.0))
    _poll(
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s == "Available",
        _left(ctx, 120.0),
        "bot Available",
    )
    return bot_id


def _locale_status(lex, bot_id: str) -> str:
    status = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
        "botLocaleStatus"
    ]
    if status == "Failed":
        raise AssertionError("the bot locale reached Failed")
    return status


def _schedule_intent(lex, bot_id: str) -> None:
    """An intent with one required AMAZON.Time slot and its dialog code hook switched on."""
    utterances = [
        {"utterance": "schedule a call"},
        {"utterance": "schedule a call at {callTime}"},
        {"utterance": "book a call for {callTime}"},
    ]
    intent_id = lex.create_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentName="ScheduleCall",
        sampleUtterances=utterances,
        dialogCodeHook={"enabled": True},
    )["intentId"]
    slot_id = lex.create_slot(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentId=intent_id,
        slotName=_SLOT,
        slotTypeId="AMAZON.Time",
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": "At what time?"}}}],
                "maxRetries": 1,
            },
        },
    )["slotId"]
    lex.update_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentId=intent_id,
        intentName="ScheduleCall",
        sampleUtterances=utterances,
        dialogCodeHook={"enabled": True},
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
    )


def _attach_hook(ctx, lex, lam, bot_id: str, fn_arn: str) -> str:
    """Grant the bot's test alias invoke on the function, then point the alias at it."""
    aliases = []
    token = None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"a new bot should carry one alias, found {len(aliases)}"
    alias_id, alias_name = aliases[0]["botAliasId"], aliases[0]["botAliasName"]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="lex-test-alias",
        Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id,
        botAliasId=alias_id,
        botAliasName=alias_name,
        botVersion="DRAFT",
        botAliasLocaleSettings={
            _LOCALE: {
                "enabled": True,
                "codeHookSpecification": {
                    "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}
                },
            }
        },
    )
    _poll(
        lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
        lambda s: s == "Available",
        _left(ctx, 60.0),
        "bot alias Available",
    )
    return alias_id


def _say(ctx, rt, bot_id: str, alias_id: str, text: str) -> dict:
    """One turn in a fresh session; a 424 while the new invoke grant propagates is retried."""
    deadline = time.monotonic() + _left(ctx, 60.0)
    for attempt in range(8):
        try:
            return rt.recognize_text(
                botId=bot_id,
                botAliasId=alias_id,
                localeId=_LOCALE,
                sessionId=ctx.unique_name("sim2real-xsvc-s-"),
                text=text,
            )
        except ClientError as exc:
            if (
                exc.response["Error"]["Code"] != "DependencyFailedException"
                or attempt == 7
                or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    raise AssertionError("unreachable")


def _hook_view(answer: dict) -> dict:
    attrs = answer["sessionState"].get("sessionAttributes") or {}
    assert "hookSaw" in attrs, (
        f"the answer carries no attribute from the dialog hook; attributes were {attrs!r}"
    )
    return json.loads(attrs["hookSaw"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ambiguous AMAZON.Time reaches the dialog hook with a null interpretedValue and both
    clock readings in resolvedValues, while an unambiguous time arrives interpreted.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/built-in-slot-time.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    lex = ctx.client("lexv2-models")
    rt = ctx.client("lexv2-runtime")

    fn_arn = _function(ctx, lam, logs, _role(ctx, iam, "lambda.amazonaws.com"))
    bot_id = _bot(ctx, lex, _role(ctx, iam, "lexv2.amazonaws.com"))
    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.40
    )
    _poll(
        lambda: _locale_status(lex, bot_id),
        lambda s: s == "NotBuilt",
        _left(ctx, 120.0),
        "locale NotBuilt",
    )
    _schedule_intent(lex, bot_id)
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _poll(
        lambda: _locale_status(lex, bot_id),
        lambda s: s == "Built",
        _left(ctx, 420.0),
        "locale Built",
    )
    alias_id = _attach_hook(ctx, lex, lam, bot_id, fn_arn)

    exact = _hook_view(_say(ctx, rt, bot_id, alias_id, "schedule a call at 10 AM"))
    assert exact["source"] == "DialogCodeHook", (
        f"the hook ran as {exact['source']!r}, expected 'DialogCodeHook'"
    )
    exact_value = (exact["slots"].get(_SLOT) or {}).get("value") or {}
    assert exact_value.get("interpretedValue") == "10:00", (
        f"an unambiguous '10 AM' reached the hook as {exact_value!r}; expected "
        "interpretedValue '10:00'"
    )
    assert exact_value.get("resolvedValues") == ["10:00"], (
        f"an unambiguous '10 AM' carried resolvedValues {exact_value.get('resolvedValues')!r}, "
        "expected ['10:00']"
    )

    answer = _say(ctx, rt, bot_id, alias_id, "schedule a call at 10 o'clock")
    vague = _hook_view(answer)
    assert vague["source"] == "DialogCodeHook", (
        f"the hook ran as {vague['source']!r}, expected 'DialogCodeHook'"
    )
    slot = vague["slots"].get(_SLOT)
    assert slot is not None, f"the hook received no {_SLOT} slot entry: {vague['slots']!r}"
    value = slot["value"]
    assert value.get("interpretedValue") is None, (
        f"an ambiguous time reached the hook with interpretedValue "
        f"{value.get('interpretedValue')!r}, expected null"
    )
    assert sorted(value.get("resolvedValues") or []) == ["10:00", "22:00"], (
        f"an ambiguous '10 o'clock' carried resolvedValues {value.get('resolvedValues')!r}, "
        "expected the morning and evening readings 10:00 and 22:00"
    )
    action = answer["sessionState"]["dialogAction"]
    assert action.get("type") == "ElicitSlot" and action.get("slotToElicit") == _SLOT, (
        f"after the hook left {_SLOT} unfilled Lex answered {action!r}, expected ElicitSlot "
        f"of {_SLOT}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
