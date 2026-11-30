"""dialog-hook-event-carries-an-unambiguous-time-as-its-interpreted-value."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-event-carries-an-unambiguous-time-as-its-interpreted-value"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "ReserveCourt"
_SLOT = "StartTime"

# The dialog hook copies what Lex handed it for the time slot into a session attribute, then
# closes the intent, so the event the function received is readable from the runtime answer.
_FUNCTION_SOURCE = '''
import json

def handler(event, context):
    state = event["sessionState"]
    slot = (state["intent"].get("slots") or {}).get("StartTime") or {}
    seen = slot.get("value") or {}
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": {
                "source": event.get("invocationSource", ""),
                "seen": json.dumps({
                    "originalValue": seen.get("originalValue"),
                    "interpretedValue": seen.get("interpretedValue"),
                    "resolvedValues": seen.get("resolvedValues"),
                }),
            },
        },
        "messages": [{"contentType": "PlainText", "content": "noted"}],
    }
'''


def _teardown(undo, *gone_codes):
    """Run undo(); only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 45.0))


def _until(ctx, read, ok, what, cap=240.0):
    """Poll read() until ok(value) holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _assumable(ctx, make, what):
    """Retry make() while IAM has not yet made a new role assumable; at most 10 attempts."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return make()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was never accepted: {last!r}")


def _service_role(ctx, principal, prefix):
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx, lam):
    """The hook function. Its role grants nothing, so it never writes a log group."""
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-timehook-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _FUNCTION_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-timehook-")
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s != "Pending", "the function to leave Pending")
    return name, arn


def _remove_bot(lm, bot_id):
    """Delete the bot and wait until it is gone, so the role it uses outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still listed 45 s after DeleteBot")


def _locale_status(lm, bot_id):
    return lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                  localeId=_LOCALE)["botLocaleStatus"]


def _bot(ctx, lm, lam, fn_name, fn_arn):
    """A built bot whose one intent runs the dialog hook, wired to the function on its alias."""
    role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-timebot-")
    bot_name = ctx.unique_name("sim2real-xsvc-timebot-")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot to become Available")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: _locale_status(lm, bot_id), lambda s: s == "NotBuilt",
           "the locale to be created")
    utterances = [{"utterance": "reserve a court at {StartTime}"},
                  {"utterance": "book the tennis court for {StartTime}"},
                  {"utterance": "reserve a tennis court"}]
    intent_id = lm.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
        sampleUtterances=utterances, dialogCodeHook={"enabled": True})["intentId"]
    prompt = {"messageGroups": [{"message": {"plainTextMessage": {"value": "What time?"}}}],
              "maxRetries": 1, "allowInterrupt": True}
    slot_id = lm.create_slot(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentId=intent_id,
        slotName=_SLOT, slotTypeId="AMAZON.Time",
        valueElicitationSetting={"slotConstraint": "Required",
                                 "promptSpecification": prompt})["slotId"]
    lm.update_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentId=intent_id,
        intentName=_INTENT, sampleUtterances=utterances, dialogCodeHook={"enabled": True},
        slotPriorities=[{"priority": 1, "slotId": slot_id}])
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(ctx, lambda: _locale_status(lm, bot_id),
                   lambda s: s in ("Built", "Failed"), "the locale build", cap=420.0)
    assert built == "Built", f"the locale build ended {built!r}, expected 'Built'"

    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"a new bot listed {len(aliases)} aliases, expected its draft alias"
    alias_id, alias_name = aliases[0]["botAliasId"], aliases[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "the alias to become Available")
    return bot_id, alias_id


def _hook_saw(answer):
    attrs = answer["sessionState"].get("sessionAttributes") or {}
    assert attrs.get("source") == "DialogCodeHook", (
        f"the turn's session attributes are {attrs!r}; expected the dialog hook's reply"
    )
    return json.loads(attrs["seen"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An unambiguous time reaches the dialog hook as interpretedValue "15:30" with one resolution;
    an ambiguous one arrives with no interpretedValue and both the AM and PM resolutions.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/built-in-slot-time.html
    """
    lam = ctx.client("lambda")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx, lam)
    bot_id, alias_id = _bot(ctx, lm, lam, fn_name, fn_arn)
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    exact = lr.recognize_text(**where, sessionId=ctx.unique_name("s"),
                              text="reserve a court at 3:30 pm")
    seen = _hook_saw(exact)
    assert seen["interpretedValue"] == "15:30", (
        f"for '3:30 pm' the hook received interpretedValue {seen['interpretedValue']!r}, "
        f"expected '15:30'; the whole value was {seen!r}"
    )
    assert seen["resolvedValues"] == ["15:30"], (
        f"for '3:30 pm' the hook received resolvedValues {seen['resolvedValues']!r}, "
        "expected the single resolution ['15:30']"
    )
    assert [m["content"] for m in exact.get("messages", [])] == ["noted"], (
        f"the turn returned messages {exact.get('messages')!r}, expected the hook's 'noted'"
    )
    assert exact["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"the intent ended {exact['sessionState']['intent']['state']!r}, "
        "expected the 'Fulfilled' the hook returned"
    )

    vague = lr.recognize_text(**where, sessionId=ctx.unique_name("s"),
                              text="reserve a court at 10 o'clock")
    unsure = _hook_saw(vague)
    assert unsure["interpretedValue"] is None, (
        f"for '10 o'clock' the hook received interpretedValue {unsure['interpretedValue']!r}, "
        f"expected none for an ambiguous time; the whole value was {unsure!r}"
    )
    assert sorted(unsure["resolvedValues"] or []) == ["10:00", "22:00"], (
        f"for '10 o'clock' the hook received resolvedValues {unsure['resolvedValues']!r}, "
        "expected both resolutions 10:00 and 22:00"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
