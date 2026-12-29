"""get-session-reads-back-the-dialog-state-a-code-hook-steered."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-reads-back-the-dialog-state-a-code-hook-steered"
GROUP = "session-state"
SERVICES = ["lambda", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BrewCoffee"
_PHRASES = ["brew me a coffee", "i would like a coffee", "make a coffee please"]
_SLOTS = [("Blend", "Which blend would you like?"), ("Roast", "How dark a roast?"),
          ("Note", "Anything to add?")]

# The dialog hook skips Lex's own slot order: it fills Note with the caller's token, leaves
# Blend empty and elicits Roast, so only the hook can have produced the stored state.
_HOOK = '''
def handler(event, context):
    state = event["sessionState"]
    intent = state["intent"]
    token = (event.get("requestAttributes") or {}).get("token", "")
    slots = dict(intent.get("slots") or {})
    slots["Note"] = {"value": {"originalValue": token, "interpretedValue": token,
                               "resolvedValues": [token]}}
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["stamp"] = token
    return {
        "sessionState": {
            "sessionAttributes": attrs,
            "dialogAction": {"type": "ElicitSlot", "slotToElicit": "Roast"},
            "intent": {"name": intent["name"], "slots": slots, "state": "InProgress"},
        },
        "messages": [{"contentType": "PlainText", "content": "roast for " + token + "?"}],
    }
'''


def _left(ctx, cap_s: float) -> float:
    """A wait capped by the check's remaining budget, never under a small floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 45.0))


def _undo(fn, *gone):
    """Cleanup that calls fn(); the resource's not-found codes count as deleted, all else raises."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_for(ctx, read, want, label, cap_s=240.0):
    """Read until the value is one of ``want``; a Failed value or the deadline raises."""
    stop = time.monotonic() + _left(ctx, cap_s)
    seen = None
    while True:
        seen = read()
        if seen in want:
            return seen
        assert seen != "Failed", f"{label} reached Failed"
        if time.monotonic() > stop:
            raise AssertionError(f"{label} stayed {seen!r}, waiting for {sorted(want)!r}")
        time.sleep(2)


def _with_new_role(ctx, call, code, label):
    """Run call(), retrying the refusal a just-created role gets until IAM has propagated it."""
    pause, last = 1.0, None
    for _ in range(9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            last = exc.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{label} kept refusing the new role: {last!r}")


def _clear_log_group(logs, name, cap_s=90.0):
    """Delete the function's log group until three reads in a row no longer list it."""
    stop = time.monotonic() + cap_s
    absent = 0
    while absent < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {cap_s}s")
            time.sleep(2)


def _service_role(ctx, service, label):
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_bot(lm, bot_id, cap_s=180.0):
    """DeleteBot once the bot has left a transitional state, then wait until it is not found."""
    stop = time.monotonic() + cap_s
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("Creating", "Versioning", "Importing", "Updating"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"bot still {status!r} after {cap_s}s; not deleted")
        time.sleep(2)
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"bot still described {cap_s}s after its delete")


def _draft_alias(lm, bot_id):
    """The alias every new bot gets on its DRAFT version."""
    token = None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        for entry in page["botAliasSummaries"]:
            if entry.get("botAliasName") == "TestBotAlias":
                return entry["botAliasId"]
        token = page.get("nextToken")
        if not token:
            raise AssertionError("the bot has no TestBotAlias")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetSession returns the state a dialog code hook chose on the last turn: its elicited slot,
    the slot value and session attribute it wrote, its message, and the intent's interpretation.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_runtime_GetSession.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")

    fn_role = _service_role(ctx, "lambda.amazonaws.com", "brew-fn")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    fn = ctx.unique_name("sim2real-xsvc-brew-")
    ctx.on_cleanup(lambda n=fn: _clear_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _with_new_role(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="hook.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "InvalidParameterValueException", "Lambda")
    ctx.on_cleanup(_undo(lambda n=fn: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
              {"Active"}, "function state")

    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "brew-bot")
    bot_id = _with_new_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-brew-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "ValidationException", "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _wait_for(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")

    loc = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**loc, nluIntentConfidenceThreshold=0.40)
    _wait_for(ctx, lambda: lm.describe_bot_locale(**loc)["botLocaleStatus"], {"NotBuilt"},
              "locale")
    samples = [{"utterance": p} for p in _PHRASES]
    intent_id = lm.create_intent(**loc, intentName=_INTENT, sampleUtterances=samples,
                                 dialogCodeHook={"enabled": True})["intentId"]
    order = []
    for rank, (slot, prompt) in enumerate(_SLOTS, start=1):
        slot_id = lm.create_slot(**loc, intentId=intent_id, slotName=slot,
                                 slotTypeId="AMAZON.AlphaNumeric",
                                 valueElicitationSetting={
                                     "slotConstraint": "Required",
                                     "promptSpecification": {"maxRetries": 1, "messageGroups": [
                                         {"message": {"plainTextMessage": {"value": prompt}}}]}},
                                 )["slotId"]
        order.append({"priority": rank, "slotId": slot_id})
    lm.update_intent(**loc, intentId=intent_id, intentName=_INTENT, sampleUtterances=samples,
                     dialogCodeHook={"enabled": True}, slotPriorities=order)
    lm.build_bot_locale(**loc)
    _wait_for(ctx, lambda: lm.describe_bot_locale(**loc)["botLocaleStatus"], {"Built"},
              "locale build", cap_s=480.0)

    alias_id = _draft_alias(lm, bot_id)
    lam.add_permission(
        FunctionName=fn, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName="TestBotAlias", botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _wait_for(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
              ["botAliasStatus"], {"Available"}, "alias")

    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("brew-")
    token = "tk" + uuid.uuid4().hex[:8]
    turn = lr.recognize_text(**where, sessionId=session, text=_PHRASES[0],
                             requestAttributes={"token": token})
    said = [m.get("content") for m in turn.get("messages", [])]
    assert said == [f"roast for {token}?"], f"the turn returned messages {said!r}"

    got = lr.get_session(**where, sessionId=session)
    assert got["sessionId"] == session, f"GetSession answered for session {got['sessionId']!r}"
    state = got["sessionState"]
    action = state.get("dialogAction") or {}
    assert (action.get("type"), action.get("slotToElicit")) == ("ElicitSlot", "Roast"), (
        f"GetSession reports dialog action {action!r}, expected the hook's ElicitSlot Roast")
    intent = state.get("intent") or {}
    assert (intent.get("name"), intent.get("state")) == (_INTENT, "InProgress"), (
        f"GetSession reports intent {intent.get('name')!r} in state {intent.get('state')!r}")
    slots = intent.get("slots") or {}
    note = ((slots.get("Note") or {}).get("value") or {}).get("interpretedValue")
    assert note == token, f"GetSession holds Note {slots.get('Note')!r}, expected {token!r}"
    assert slots.get("Blend") is None, (
        f"GetSession holds Blend {slots.get('Blend')!r}, which nothing filled")
    attrs = state.get("sessionAttributes") or {}
    assert attrs == {"stamp": token}, f"GetSession holds session attributes {attrs!r}"
    stored = [m.get("content") for m in got.get("messages", [])]
    assert stored == said, f"GetSession returns messages {stored!r}, the turn returned {said!r}"
    named = [i["intent"]["name"] for i in got.get("interpretations", [])]
    assert _INTENT in named, f"GetSession interpretations name {named!r}, without {_INTENT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
