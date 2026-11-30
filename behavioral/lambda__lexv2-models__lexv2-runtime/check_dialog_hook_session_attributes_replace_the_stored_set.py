"""dialog-hook-session-attributes-replace-the-stored-set."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-session-attributes-replace-the-stored-set"
GROUP = "dialog-code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderTea"

# Dialog hook: prompts with the session attribute names it was handed, and by the request
# attribute "op" replaces the stored set with one new attribute, leaves it out, or empties it.
_HOOK_SOURCE = '''
import json


def handler(event, context):
    state = event["sessionState"]
    held = state.get("sessionAttributes") or {}
    op = (event.get("requestAttributes") or {}).get("op", "")
    reply = {"dialogAction": {"type": "ElicitSlot", "slotToElicit": "Cups"},
             "intent": {"name": state["intent"]["name"],
                        "slots": state["intent"].get("slots") or {}, "state": "InProgress"}}
    if op == "replace":
        reply["sessionAttributes"] = {"issued": held.get("ticket", "")[::-1]}
    elif op == "erase":
        reply["sessionAttributes"] = {}
    return {"sessionState": reply,
            "messages": [{"contentType": "PlainText", "content": json.dumps(sorted(held))}]}
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """Run undo(); a code in gone_codes means already deleted, anything else raises."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _poll(read, done, what, budget_s):
    """Read until done(value) holds; a Failed status or the deadline raises."""
    stop = time.monotonic() + budget_s
    value = None
    while time.monotonic() < stop:
        value = read()
        if done(value):
            return value
        if value == "Failed":
            raise AssertionError(f"{what} went to Failed")
        time.sleep(2)
    raise AssertionError(f"{what} was still {value!r} after {budget_s:.0f}s")


def _assumable_retry(call, what):
    """Retry call() while a role created moments ago is not yet usable by the service."""
    pause, last = 1.0, None
    for _ in range(9):
        try:
            return call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                     "ValidationException"):
                raise
            last = err.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the role stayed unusable; last refusal {last!r}")


def _service_role(ctx, principal, stem):
    """A permissionless role trusting principal, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The hook function; its role grants nothing, so it never writes a log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "teahook")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-teahook-")
    arn = _assumable_retry(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(lm, bot_id):
    """Delete the bot and wait for it to be gone, so its role is removed after it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 60
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still described 60s after DeleteBot")


def _slot(lm, where, intent_id, name, type_id, prompt):
    """A required slot with one prompt; returns its id."""
    spec = {"slotConstraint": "Required", "promptSpecification": {
        "maxRetries": 1,
        "messageGroups": [{"message": {"plainTextMessage": {"value": prompt}}}]}}
    return lm.create_slot(slotName=name, slotTypeId=type_id, intentId=intent_id,
                          valueElicitationSetting=spec, **where)["slotId"]


def _hooked_bot(ctx, fn_name, fn_arn):
    """A built tea bot whose draft alias runs fn_arn as its dialog code hook."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "teabot")
    bot_name = ctx.unique_name("sim2real-xsvc-teabot-")
    bot_id = _assumable_retry(lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _poll(lambda: lm.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          "bot", 120)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(nluIntentConfidenceThreshold=0.40, **where)
    _poll(lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "NotBuilt", "locale", 120)
    size_type = lm.create_slot_type(
        slotTypeName="TeaSize", valueSelectionSetting={"resolutionStrategy": "TopResolution"},
        slotTypeValues=[{"sampleValue": {"value": "large"}, "synonyms": [{"value": "big"}]},
                        {"sampleValue": {"value": "small"}, "synonyms": [{"value": "tiny"}]}],
        **where)["slotTypeId"]
    utterances = [{"utterance": u} for u in
                  ("order some tea", "i would like tea", "get me tea", "order a {Size} tea")]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True}, **where)["intentId"]
    size_id = _slot(lm, where, intent_id, "Size", size_type, "Which size of tea?")
    cups_id = _slot(lm, where, intent_id, "Cups", "AMAZON.Number", "How many cups?")
    lm.update_intent(intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
                     dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": size_id},
                                     {"priority": 2, "slotId": cups_id}], **where)
    lm.build_bot_locale(**where)
    _poll(lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "Built", "locale build", max(60, min(420, _time_left(ctx) - 120)))
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"the new bot lists {len(drafts)} DRAFT aliases, expected 1"
    alias_id, alias_name = drafts[0]["botAliasId"], drafts[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _poll(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
          lambda s: s == "Available", "alias", 120)
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _turn(lr, target, session, text, op, **extra):
    """One RecognizeText turn: (attribute names the hook was handed, returned session state)."""
    reply = lr.recognize_text(sessionId=session, text=text, requestAttributes={"op": op},
                              **target, **extra)
    contents = [m.get("content") for m in reply.get("messages", [])]
    assert len(contents) == 1, f"the {op} turn returned {reply.get('messages')!r}, expected one"
    return json.loads(contents[0]), reply["sessionState"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Session attributes a dialog hook returns replace the stored set and reach the client.

    A reply without them keeps the stored set, and an empty map erases it for later turns.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/context-mgmt-session-attribs.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    target = _hooked_bot(ctx, fn_name, fn_arn)
    session = ctx.unique_name("sim2real-tea-")
    ticket = ctx.unique_name("t")
    issued = {"issued": ticket[::-1]}

    handed, state = _turn(lr, target, session, "order some tea", "replace",
                          sessionState={"sessionAttributes": {"ticket": ticket, "extra": "1"}})
    assert handed == ["extra", "ticket"], (
        f"the hook was handed attributes {handed!r}, expected the client's extra and ticket"
    )
    assert state.get("sessionAttributes") == issued, (
        f"the client got attributes {state.get('sessionAttributes')!r}, expected only the "
        f"hook's replacement {issued!r}"
    )
    stored = lr.get_session(sessionId=session, **target)["sessionState"]
    assert stored.get("sessionAttributes") == issued, (
        f"GetSession reads {stored.get('sessionAttributes')!r} after the replace, "
        f"expected {issued!r}"
    )

    handed, state = _turn(lr, target, session, "3", "keep")
    assert handed == ["issued"], (
        f"the next turn's hook was handed {handed!r}, expected only the stored issued attribute"
    )
    assert state.get("sessionAttributes") == issued, (
        f"a hook reply without attributes returned {state.get('sessionAttributes')!r} to the "
        f"client, expected the stored {issued!r}"
    )

    handed, state = _turn(lr, target, session, "4", "erase")
    assert handed == ["issued"], f"the erasing turn's hook was handed {handed!r}, expected issued"
    assert state.get("sessionAttributes", {}) == {}, (
        f"after the hook returned an empty map the client got {state.get('sessionAttributes')!r}"
    )
    stored = lr.get_session(sessionId=session, **target)["sessionState"]
    assert stored.get("sessionAttributes", {}) == {}, (
        f"GetSession reads {stored.get('sessionAttributes')!r} after the erase, expected none"
    )
    handed, _ = _turn(lr, target, session, "5", "keep")
    assert handed == [], f"after the erase the hook was handed {handed!r}, expected no attributes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
