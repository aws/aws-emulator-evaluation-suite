"""close-reply-with-an-incompatible-intent-state-is-refused."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "close-reply-with-an-incompatible-intent-state-is-refused"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_INTENT = "OrderCoffee"
_SAID = "I would like to order a coffee"
_REFUSED = (
    "Invalid Lambda Response: Received invalid response from Lambda: Cannot construct instance "
    "of `IntentResponse`, problem: IntentState cannot be ReadyForFulfillment when "
    "DialogActionType is not Delegate. at [Source: UNKNOWN; byte offset: #UNKNOWN]"
)

# Fulfillment hook: a Close reply naming the intent and its state, or, when the session asks
# for it, the same Close with an intent state Close does not accept.
_HANDLER = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["answeredBy"] = "hook"
    intent = {"name": state["intent"]["name"], "state": "Fulfilled"}
    if attrs.get("reply") == "partial":
        intent["state"] = "ReadyForFulfillment"
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": intent,
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText", "content": "order " + attrs.get("ticket", "") + " placed"}],
    }
'''


def _wait_s(ctx, cap: float, floor: float = 20.0) -> float:
    """A wait bounded by the check's remaining time, never below ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 45.0))


def _gone(undo, *not_found):
    """Cleanup running ``undo``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _poll(ctx, read, done, what, cap=300.0):
    """Read until ``done(value)``; fail naming the last value once the bound runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap)
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _while_role_propagates(ctx, call, what):
    """Retry ``call`` while a role created moments ago is not yet assumable by the service."""
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "InvalidParameterValueException", "ValidationException"
            ):
                raise
            seen = exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what} kept refusing the new role: {seen!r}")


def _service_role(ctx, principal, stem):
    """A role only ``principal`` may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _reap_log_group(logs, name, budget_s=30.0):
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _hook_function(ctx):
    """The check's own code hook function; its role grants nothing, so it writes no logs."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("coffee_hook.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    arn = _while_role_propagates(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="coffee_hook.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK},
    )["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """DeleteBot, then wait until it reads as not found so its role outlives it."""
    _gone(lambda: lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
          "ResourceNotFoundException")()
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"bot {bot_id} still described 45s after DeleteBot")


def _fulfilled_bot(ctx):
    """A built bot whose one intent is fulfilled by the check's own function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id = _while_role_propagates(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lm, b))
    _poll(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
          lambda s: s not in ("Creating",), "the bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _poll(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s not in ("Creating",), "the locale")
    lm.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
        sampleUtterances=[{"utterance": u} for u in (
            "I would like to order a coffee", "order me a coffee", "get me a cup of coffee")],
        fulfillmentCodeHook={"enabled": True},
    )
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _poll(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
        lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"), "the build", cap=600)
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}")
    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    draft = [a for a in aliases if a.get("botVersion") == "DRAFT"]
    assert len(draft) == 1, f"expected one alias on DRAFT, found {len(draft)}"
    alias_id, alias_name = draft[0]["botAliasId"], draft[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-bot-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _poll(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
          lambda s: s == "Available", "the alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _refusal(call):
    """The (code, message) ``call`` is refused with; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the turn to be refused, it succeeded: {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A fulfillment hook's Close reply whose intent state is ReadyForFulfillment, not one Close
    accepts, fails the turn with DependencyFailedException; a Fulfilled Close fulfils the intent.
    The session then keeps only the caller's attributes: no intent, none of the hook's reply.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    rt = ctx.client("lexv2-runtime")
    bot = _fulfilled_bot(ctx)
    ticket = ctx.unique_name("t")
    session = ctx.unique_name("sim2real-sess-")
    partial = {"reply": "partial", "ticket": ticket}

    code, message = _refusal(lambda: rt.recognize_text(
        **bot, sessionId=session, text=_SAID, sessionState={"sessionAttributes": partial}))
    assert (code, message) == ("DependencyFailedException", _REFUSED), (
        f"a Close reply with intent state ReadyForFulfillment gave {code!r} {message!r}, expected "
        f"DependencyFailedException {_REFUSED!r}")
    after = rt.get_session(**bot, sessionId=session)["sessionState"]
    kept = (after.get("intent"), after.get("dialogAction"), after["sessionAttributes"],
            after["activeContexts"])
    assert kept == (None, None, partial, []), (
        f"after the refused turn GetSession holds {after!r}; expected no intent, no dialog action, "
        f"no active context and only the caller's attributes {partial!r}, none of the hook's reply")

    # Control: the same turn on the same session, with the Close reply complete.
    whole = {"reply": "whole", "ticket": ticket}
    done = rt.recognize_text(**bot, sessionId=session, text=_SAID,
                             sessionState={"sessionAttributes": whole})
    texts = [m.get("content") for m in done.get("messages") or []]
    assert texts == [f"order {ticket} placed"], (
        f"the complete Close reply produced messages {texts!r}, expected the function's own")
    intent = done["sessionState"]["intent"]
    assert (intent["name"], intent["state"]) == (_INTENT, "Fulfilled"), (
        f"the complete Close reply left the intent at {intent!r}")
    held = rt.get_session(**bot, sessionId=session)["sessionState"]
    assert (held["intent"]["state"], held.get("sessionAttributes")) == (
            "Fulfilled", {**whole, "answeredBy": "hook"}), (
        f"GetSession after the control turn holds {held.get('intent')!r} "
        f"{held.get('sessionAttributes')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
