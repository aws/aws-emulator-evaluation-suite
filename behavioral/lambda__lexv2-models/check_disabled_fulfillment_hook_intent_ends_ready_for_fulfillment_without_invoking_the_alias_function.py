"""disabled-fulfillment-hook-intent-ends-ready-for-fulfillment-without-invoking-the-alias-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-fulfillment-hook-intent-ends-ready-for-fulfillment-without-invoking-the-alias-function"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"

# Every invocation stamps the intent it ran for into a session attribute; a turn that comes back
# without the stamp ended without the function, since Lex V2 waits for a code hook's answer.
_HANDLER = '''
def handler(event, context):
    intent = event["sessionState"]["intent"]
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": intent,
            "sessionAttributes": {"ranFor": intent.get("name") or ""},
        }
    }
'''

_GREET = [{"utterance": "say hello to me"}, {"utterance": "greet me please"}]
_WEATHER = [{"utterance": "how is the weather"}, {"utterance": "tell me the forecast"}]


def _quiet_if_missing(undo, *missing):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _settle(ctx, read, ready, what, cap_s=600.0):
    """Re-read until ``ready`` holds, inside the check's remaining time; raise naming the last read."""
    left = ctx.time_left()
    limit = min(cap_s, max(30.0, (left if left is not None else cap_s) - 90.0))
    stop = time.monotonic() + limit
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _with_backoff(ctx, call, code):
    """``call()``, retried with backoff while a just-created role still answers ``code``."""
    attempt = 0
    while True:
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            if (exc.response["Error"]["Code"] != code or attempt >= 9
                    or (left is not None and left < 120)):
                raise
            time.sleep(min(2 ** attempt, 15))
            attempt += 1


def _trusting(ctx, iam, principal):
    """A role with no permissions that ``principal`` may assume; deleted in cleanup."""
    name = ctx.unique_name("sim2real-xsvc-n-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_missing(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _stamper(ctx, lam, role_arn):
    """Deploy the stamping function and wait until it is Active."""
    name = ctx.unique_name("sim2real-xsvc-stamp-")
    pkg = io.BytesIO()
    with zipfile.ZipFile(pkg, "w") as zf:
        zf.writestr("stamp.py", _HANDLER)
    arn = _with_backoff(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="stamp.handler",
        Code={"ZipFile": pkg.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
    )["FunctionArn"], "InvalidParameterValueException")
    ctx.on_cleanup(_quiet_if_missing(lambda n=name: lam.delete_function(FunctionName=n),
                                     "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _retire_bot(ctx, lex, bot_id):
    """Delete the bot and wait for it to be gone before its role and function are removed."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def current():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _settle(ctx, current, lambda s: s is None, "the bot deletion", cap_s=150.0)


def _build(ctx, lex, draft):
    lex.build_bot_locale(**draft)
    out = _settle(ctx, lambda: lex.describe_bot_locale(**draft),
                  lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
                  "the locale build")
    assert out["botLocaleStatus"] == "Built", (
        f"the locale build ended {out['botLocaleStatus']!r}: {out.get('failureReasons')!r}")


def _draft_alias_of(lex, bot_id):
    """The bot's alias serving DRAFT, read across every page of its alias list."""
    seen, token = [], None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        seen.extend(page["botAliasSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    hits = [a for a in seen if a.get("botVersion") == "DRAFT"]
    assert len(hits) == 1, f"expected one alias serving DRAFT, saw {len(hits)} of {len(seen)}"
    return hits[0]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An intent whose fulfillment code hook is disabled ends ReadyForFulfillment without invoking
    the alias function, while a hook-enabled sibling invokes it; enabling the hook makes it invoke.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/intent-fulfillment.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    lex = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_name, fn_arn = _stamper(ctx, lam, _trusting(ctx, iam, "lambda.amazonaws.com"))
    bot_role = _trusting(ctx, iam, "lexv2.amazonaws.com")
    bot_id = _with_backoff(ctx, lambda: lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-hookoff-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"], "ValidationException")
    ctx.on_cleanup(lambda b=bot_id: _retire_bot(ctx, lex, b))
    _settle(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
            lambda s: s != "Creating", "the bot to leave Creating")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lex.create_bot_locale(nluIntentConfidenceThreshold=0.4, **draft)
    _settle(ctx, lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"],
            lambda s: s != "Creating", "the locale to leave Creating")
    lex.create_intent(intentName="Greet", sampleUtterances=_GREET,
                      fulfillmentCodeHook={"enabled": True}, **draft)
    weather_id = lex.create_intent(intentName="Weather", sampleUtterances=_WEATHER,
                                   fulfillmentCodeHook={"enabled": False}, **draft)["intentId"]
    _build(ctx, lex, draft)

    alias = _draft_alias_of(lex, bot_id)
    alias_id = alias["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lexv2-stamp", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _settle(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
            lambda a: a["botAliasStatus"] == "Available"
            and a.get("botAliasLocaleSettings", {}).get(_LOCALE, {}).get("codeHookSpecification"),
            "the alias to carry the code hook")

    def turn(text):
        state = runtime.recognize_text(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                                       sessionId=ctx.unique_name("sim2real-xsvc-k-"),
                                       text=text)["sessionState"]
        return state["intent"].get("name"), state["intent"].get("state"), \
            (state.get("sessionAttributes") or {}).get("ranFor")

    # The enabled sibling proves the alias, permission and function deliver on this bot.
    control = turn("greet me please")
    assert control == ("Greet", "Fulfilled", "Greet"), (
        f"the hook-enabled intent answered {control!r}, expected it to be fulfilled by the function")
    blocked = turn("tell me the forecast")
    assert blocked[0] == "Weather", f"the forecast turn matched intent {blocked[0]!r}, not Weather"
    assert blocked[2] is None, (
        f"the hook-disabled intent carried the function's stamp {blocked[2]!r}, so the function "
        "was invoked for it")
    assert blocked[1] == "ReadyForFulfillment", (
        f"the hook-disabled intent ended in state {blocked[1]!r}, expected ReadyForFulfillment "
        "with no function to fulfil it")

    # Repair only the hook flag; the same utterance must now reach the same function.
    lex.update_intent(intentId=weather_id, intentName="Weather", sampleUtterances=_WEATHER,
                      fulfillmentCodeHook={"enabled": True}, **draft)
    _build(ctx, lex, draft)
    repaired = turn("tell me the forecast")
    assert repaired == ("Weather", "Fulfilled", "Weather"), (
        f"after enabling its fulfillment hook the Weather intent answered {repaired!r}, "
        "expected the function's stamp")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
