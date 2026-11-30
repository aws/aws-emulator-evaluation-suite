"""dialog-code-hook-failed-intent-takes-the-failure-response."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-code-hook-failed-intent-takes-the-failure-response"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_INTENT = "AccountBalance"
_LABEL = "balanceLookup"
_SAID = "what is my account balance"
_ON_SUCCESS = "Your balance lookup went through."
_ON_FAILURE = "Your balance lookup could not be completed."
_ON_TIMEOUT = "Your balance lookup took too long."

# The hook copies the label and source Lex sent it into the session, then reports the intent
# Failed when the caller asks for a refusal and InProgress otherwise. It never raises.
_HANDLER = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["seenLabel"] = event.get("invocationLabel") or "none"
    attrs["seenSource"] = event.get("invocationSource") or "none"
    verdict = "Failed" if attrs.get("verdict") == "refuse" else "InProgress"
    return {
        "sessionState": {
            "dialogAction": {"type": "Delegate"},
            "intent": {"name": state["intent"]["name"], "state": verdict},
            "sessionAttributes": attrs,
        }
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
        zf.writestr("balance_hook.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    arn = _while_role_propagates(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="balance_hook.handler", Role=role,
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


def _reply(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "allowInterrupt": True}


def _hooked_bot(ctx):
    """A built bot whose one intent calls the hook in its initial response."""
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
    end = {"dialogAction": {"type": "EndConversation"}}
    lm.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
        sampleUtterances=[{"utterance": u} for u in (
            "what is my account balance", "show my balance", "how much is in my account")],
        dialogCodeHook={"enabled": True},
        initialResponseSetting={"codeHook": {
            "active": True, "enableCodeHookInvocation": True, "invocationLabel": _LABEL,
            "postCodeHookSpecification": {
                "successResponse": _reply(_ON_SUCCESS), "successNextStep": end,
                "failureResponse": _reply(_ON_FAILURE), "failureNextStep": end,
                "timeoutResponse": _reply(_ON_TIMEOUT), "timeoutNextStep": end,
            },
        }},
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


def _texts(answer):
    return [m.get("content") for m in answer.get("messages") or []]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dialog code hook that reports the intent Failed gets the failure response, and one that
    succeeds gets the success response; the function sees the hook's invocation label either way.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/paths-code-hook.html
    """
    rt = ctx.client("lexv2-runtime")
    bot = _hooked_bot(ctx)

    ok_session = ctx.unique_name("sim2real-sess-")
    ok = rt.recognize_text(**bot, sessionId=ok_session, text=_SAID,
                           sessionState={"sessionAttributes": {"verdict": "accept"}})
    assert ok["sessionState"]["intent"]["name"] == _INTENT, (
        f"the utterance resolved to {ok['sessionState']['intent']!r}, expected {_INTENT!r}")
    assert _texts(ok) == [_ON_SUCCESS], (
        f"a hook that succeeded produced messages {_texts(ok)!r}, expected only {_ON_SUCCESS!r}")

    bad_session = ctx.unique_name("sim2real-sess-")
    bad = rt.recognize_text(**bot, sessionId=bad_session, text=_SAID,
                            sessionState={"sessionAttributes": {"verdict": "refuse"}})
    assert _texts(bad) == [_ON_FAILURE], (
        f"a hook that reported the intent Failed produced messages {_texts(bad)!r}, "
        f"expected only {_ON_FAILURE!r}")
    assert bad["sessionState"]["intent"]["state"] == "Failed", (
        f"the intent after a Failed hook reply is {bad['sessionState']['intent']!r}")

    # The attributes the function wrote come back through the session store: proof Lex invoked
    # the function with this hook's label rather than answering from configuration alone.
    for session, verdict in ((ok_session, "accept"), (bad_session, "refuse")):
        held = rt.get_session(**bot, sessionId=session)["sessionState"].get("sessionAttributes")
        want = {"verdict": verdict, "seenLabel": _LABEL, "seenSource": "DialogCodeHook"}
        assert held == want, f"GetSession for the {verdict} turn holds {held!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
