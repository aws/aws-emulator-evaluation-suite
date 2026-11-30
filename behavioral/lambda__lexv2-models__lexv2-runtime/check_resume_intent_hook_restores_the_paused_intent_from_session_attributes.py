"""resume-intent-hook-restores-the-paused-intent-from-session-attributes."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-intent-hook-restores-the-paused-intent-from-session-attributes"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_BOOKING = "ReserveTable"
_PAUSE = "PauseChat"
_RESUME = "ResumeChat"

# One function for every hook: while a booking is collected it parks the captured slots in a
# session attribute; on resume it records what Lex handed it, then rebuilds the parked booking.
_FULFILLER = '''
import json

def handler(event, context):
    state = event["sessionState"]
    intent = state["intent"]
    attrs = dict(state.get("sessionAttributes") or {})
    name = intent["name"]
    if name == "ReserveTable" and event.get("invocationSource") == "FulfillmentCodeHook":
        intent["state"] = "Fulfilled"
        return {"sessionState": {"dialogAction": {"type": "Close"}, "intent": intent,
                                 "sessionAttributes": attrs},
                "messages": [{"contentType": "PlainText", "content": "Your table is booked."}]}
    if name == "ReserveTable":
        filled = {k: v for k, v in (intent.get("slots") or {}).items() if v}
        attrs["parked"] = json.dumps(filled, sort_keys=True)
        return {"sessionState": {"dialogAction": {"type": "Delegate"}, "intent": intent,
                                 "sessionAttributes": attrs}}
    if name == "PauseChat":
        attrs["pauses"] = str(int(attrs.get("pauses", "0")) + 1)
        return {"sessionState": {"dialogAction": {"type": "Close"},
                                 "intent": {"name": name, "state": "Fulfilled"},
                                 "sessionAttributes": attrs},
                "messages": [{"contentType": "PlainText", "content": "Paused."}]}
    attrs["resumedFrom"] = name
    attrs["resumeSlots"] = json.dumps(intent.get("slots") or {}, sort_keys=True)
    parked = json.loads(attrs.get("parked", "{}"))
    return {"sessionState": {"dialogAction": {"type": "ElicitSlot", "slotToElicit": "Seating"},
                             "intent": {"name": "ReserveTable", "slots": parked,
                                        "state": "InProgress"},
                             "sessionAttributes": attrs},
            "messages": [{"contentType": "PlainText", "content": "Window, patio or booth?"}]}
'''


def _undo(fn, *gone):
    """A cleanup that runs fn() and treats only the resource's own not-found codes as done."""

    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _bound(ctx, cap_s):
    """How long a wait may run: at most cap_s, inside what is left of the check, never below 15 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 20.0))


def _settle(ctx, read, wanted, what, cap_s=240):
    """Poll read() until it lands in wanted; raise naming the last value otherwise."""
    deadline = time.monotonic() + _bound(ctx, cap_s)
    while True:
        seen = read()
        if seen in wanted:
            return seen
        assert seen != "Failed", f"{what} went to 'Failed' instead of {sorted(wanted)}"
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {seen!r}; wanted one of {sorted(wanted)}")
        time.sleep(2)


def _trusting_role(ctx, principal, stem):
    """A tagged role with no permissions that the given service principal may assume."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _while_role_settles(ctx, call, what):
    """Run call(), retrying with backoff while a just-created role is not yet usable."""
    deadline = time.monotonic() + _bound(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was not usable after 10 attempts")


def _fulfiller(ctx):
    """The fulfillment function; its role grants nothing, so it writes no logs."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _trusting_role(ctx, "lambda.amazonaws.com", "lexfn")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("fulfil.py", _FULFILLER)
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="fulfil.handler", Role=role_arn,
        Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_undo(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until it is gone, so the roles it used outlive it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _bound(ctx, 45)
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the bot is still {status!r} after DeleteBot")
        time.sleep(2)


def _draft_alias_id(lm, bot_id):
    """The one alias that serves the DRAFT version, read across every page."""
    ids, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        ids += [a["botAliasId"] for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            return ids




def _say(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}]}


def _required(text):
    return {"slotConstraint": "Required", "promptSpecification": {**_say(text), "maxRetries": 1}}


def _define_intents(lm, locale):
    """A two-slot booking intent with dialog and fulfillment hooks, plus pause and resume."""
    seats = lm.create_slot_type(
        **locale, slotTypeName="Seatings",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("window", "patio", "booth")],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    plain = [{"utterance": u} for u in ("reserve a table", "book a table", "I need a table")]
    booking = lm.create_intent(**locale, intentName=_BOOKING, sampleUtterances=plain)["intentId"]
    guests = lm.create_slot(**locale, intentId=booking, slotName="Guests",
                            slotTypeId="AMAZON.Number",
                            valueElicitationSetting=_required("How many guests?"))["slotId"]
    seating = lm.create_slot(**locale, intentId=booking, slotName="Seating", slotTypeId=seats,
                             valueElicitationSetting=_required("Window, patio or booth?"))["slotId"]
    lm.update_intent(
        **locale, intentId=booking, intentName=_BOOKING,
        sampleUtterances=plain + [{"utterance": "reserve a table for {Guests} guests"}],
        slotPriorities=[{"priority": 1, "slotId": guests}, {"priority": 2, "slotId": seating}],
        dialogCodeHook={"enabled": True}, fulfillmentCodeHook={"enabled": True})
    lm.create_intent(**locale, intentName=_PAUSE, parentIntentSignature="AMAZON.PauseIntent",
                     fulfillmentCodeHook={"enabled": True})
    lm.create_intent(**locale, intentName=_RESUME, parentIntentSignature="AMAZON.ResumeIntent",
                     fulfillmentCodeHook={"enabled": True})


def _wired_bot(ctx):
    """A built bot whose code hooks all run the check's own function, through DRAFT."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _trusting_role(ctx, "lexv2.amazonaws.com", "lexbot")
    fn_name, fn_arn = _fulfiller(ctx)
    bot_name = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], f"bot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _settle(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    locale = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    _settle(ctx, lambda: lm.describe_bot_locale(**locale)["botLocaleStatus"], {"NotBuilt"},
            "locale")
    _define_intents(lm, locale)
    lm.build_bot_locale(**locale)
    _settle(ctx, lambda: lm.describe_bot_locale(**locale)["botLocaleStatus"], {"Built"},
            "locale build", cap_s=420)
    aliases = _draft_alias_id(lm, bot_id)
    assert len(aliases) == 1, f"a new bot has {len(aliases)} DRAFT aliases, expected 1"
    alias_id = aliases[0]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
            {"Available"}, "alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _value(intent, slot):
    held = (intent.get("slots") or {}).get(slot) or {}
    return (held.get("value") or {}).get("interpretedValue")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lex hands a resume turn to the code hook as the resume intent with none of the paused
    intent's slots; a hook that kept them in session attributes restores the paused intent.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/built-in-intent-resume.html
    """
    lr = ctx.client("lexv2-runtime")
    bot = _wired_bot(ctx)
    session = ctx.unique_name("sim2real-sess-")

    opened = lr.recognize_text(**bot, sessionId=session, text="reserve a table for 4 guests")
    state = opened["sessionState"]
    assert (state["intent"]["name"], _value(state["intent"], "Guests"),
            state["dialogAction"].get("slotToElicit")) == (_BOOKING, "4", "Seating"), (
        f"the opening turn left {state['intent']!r} with {state['dialogAction']!r}, expected "
        f"{_BOOKING} holding Guests 4 and eliciting Seating"
    )

    paused = lr.recognize_text(**bot, sessionId=session, text="pause")
    state = paused["sessionState"]
    assert (state["intent"]["name"], state["sessionAttributes"].get("pauses")) == (_PAUSE, "1"), (
        f"'pause' ended in intent {state['intent']!r} with attributes "
        f"{state['sessionAttributes']!r}, expected {_PAUSE} run once by its hook"
    )

    resumed = lr.recognize_text(**bot, sessionId=session, text="resume")
    state = resumed["sessionState"]
    attrs = state["sessionAttributes"]
    assert (attrs.get("resumedFrom"), attrs.get("resumeSlots")) == (_RESUME, "{}"), (
        f"on 'resume' the hook recorded {attrs!r}, expected Lex to hand it {_RESUME} with no slots"
    )
    assert (state["intent"]["name"], _value(state["intent"], "Guests"),
            state["dialogAction"].get("slotToElicit")) == (_BOOKING, "4", "Seating"), (
        f"after the hook rebuilt the booking Lex holds {state['intent']!r} with "
        f"{state['dialogAction']!r}, expected {_BOOKING} with Guests 4 eliciting Seating"
    )
    assert [m.get("content") for m in resumed.get("messages", [])] == ["Window, patio or booth?"], (
        f"the resume turn returned {resumed.get('messages')!r}, expected the hook's seating prompt"
    )

    booked = lr.recognize_text(**bot, sessionId=session, text="patio")
    state = booked["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"], _value(state["intent"], "Guests"),
            _value(state["intent"], "Seating")) == (_BOOKING, "Fulfilled", "4", "patio"), (
        f"the seating turn ended in {state['intent']!r}, expected {_BOOKING} Fulfilled "
        f"with Guests 4 and Seating patio"
    )

    stored = lr.get_session(**bot, sessionId=session)["sessionState"]
    assert (stored["intent"]["name"], stored["intent"]["state"],
            _value(stored["intent"], "Seating")) == (_BOOKING, "Fulfilled", "patio"), (
        f"GetSession reads intent {stored.get('intent')!r}, expected the fulfilled booking"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
