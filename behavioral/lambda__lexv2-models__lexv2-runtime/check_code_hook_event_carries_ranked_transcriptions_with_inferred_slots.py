"""code-hook-event-carries-ranked-transcriptions-with-inferred-slots."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-carries-ranked-transcriptions-with-inferred-slots"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "ReserveCabin"
_SLOT = "nights"
_TYPED = "reserve a cabin for four nights"
_SPOKEN = "I would like to reserve a cabin for two nights"
_BUILD_BUDGET_S = 420
_PCM_TYPE = "audio/lpcm; sample-rate=8000; sample-size-bits=16; channel-count=1; is-big-endian=false"

# Dialog hook: hands back, as session attributes, the input mode and the transcriptions list
# exactly as it arrived, then lets the bot carry on.
_FUNCTION_CODE = '''
import json

def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["mode"] = str(event.get("inputMode"))
    attrs["transcripts"] = json.dumps(event.get("transcriptions"))
    return {"sessionState": {"dialogAction": {"type": "Delegate"},
                             "intent": state["intent"], "sessionAttributes": attrs}}
'''


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, reads=3, interval_s=2.0, budget_s=90.0):
    """Delete the function's log group until several reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent >= reads:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group still present after {budget_s}s of deletes")
        time.sleep(interval_s)


def _limit(ctx, budget_s):
    """A wait bound under what the runner leaves this check, never below a short floor."""
    left = ctx.time_left()
    return budget_s if left is None else max(20.0, min(budget_s, left - 60.0))


def _until(ctx, read, accept, what, budget_s=_BUILD_BUDGET_S):
    """Poll read() until accept(value); a Failed status or the bound raises with the value."""
    deadline = time.monotonic() + _limit(ctx, budget_s)
    while True:
        value = read()
        if accept(value):
            return value
        assert value != "Failed", f"{what} went to Failed"
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {value!r} at the end of its wait")
        time.sleep(2)


def _assumable(ctx, call, codes, what):
    """Retry call() while a role created moments ago is refused as not yet assumable."""
    deadline = time.monotonic() + _limit(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the new role was never accepted")


def _service_role(ctx, principal, stem):
    """A role only the named service principal may assume, with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The dialog hook; its role grants nothing, so it never writes a log group."""
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION_CODE)
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"],
        ("InvalidParameterValueException",), "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still describes 90s after DeleteBot")


def _prompt(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "maxRetries": 1}


def _built_bot(ctx, fn_name, fn_arn):
    """A built en_US bot with one slotted intent whose dialog hook is the function."""
    lm, lam = ctx.client("lexv2-models"), ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-cabins-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], ("ValidationException",), "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot")
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "the new locale")
    utterances = [{"utterance": u} for u in (
        "reserve a cabin for {nights} nights", "I would like to reserve a cabin for {nights} nights",
        "book a cabin", "reserve a cabin")]
    intent_id = lm.create_intent(**where, intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True})["intentId"]
    slot_id = lm.create_slot(**where, intentId=intent_id, slotName=_SLOT,
                             slotTypeId="AMAZON.Number", valueElicitationSetting={
                                 "slotConstraint": "Required",
                                 "promptSpecification": _prompt("How many nights?")})["slotId"]
    lm.update_intent(**where, intentId=intent_id, intentName=_INTENT,
                     sampleUtterances=utterances, dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}])
    lm.build_bot_locale(**where)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "Built", "the locale build")
    drafts, more = [], {}
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **more)
        drafts += [a["botAliasId"] for a in page["botAliasSummaries"]
                   if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        more = {"nextToken": page["nextToken"]}
    assert len(drafts) == 1, f"the bot lists {len(drafts)} aliases on DRAFT, expected 1"
    alias_id = drafts[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-alias-invoke", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    hook = {"lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}
    lm.update_bot_alias(botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
                        botVersion="DRAFT", botAliasLocaleSettings={
                            _LOCALE: {"enabled": True, "codeHookSpecification": hook}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], lambda s: s == "Available", "the alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _resolved(slot):
    """The values a transcription's slot resolved to."""
    return ((slot or {}).get("value") or {}).get("resolvedValues")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dialog hook's event lists one to three transcriptions, the top one first, each scored.

    Typed text arrives as one transcription of the exact text at confidence 1.0 with its slots.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/using-transcript-confidence-scores.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lr, polly = ctx.client("lexv2-runtime"), ctx.client("polly")
    fn_name, fn_arn = _function(ctx)
    target = _built_bot(ctx, fn_name, fn_arn)

    typed = lr.recognize_text(**target, sessionId=ctx.unique_name("typed"), text=_TYPED)
    attrs = typed["sessionState"].get("sessionAttributes") or {}
    assert attrs.get("mode") == "Text", f"the hook saw input mode {attrs.get('mode')!r}, not Text"
    seen = json.loads(attrs.get("transcripts", "null"))
    assert isinstance(seen, list) and len(seen) == 1, (
        f"typed text reached the hook with transcriptions {seen!r}, expected exactly one")
    only = seen[0]
    assert (only.get("transcription"), only.get("transcriptionConfidence")) == (_TYPED, 1.0), (
        f"the typed transcription is {only.get('transcription')!r} at "
        f"{only.get('transcriptionConfidence')!r}, expected {_TYPED!r} at 1.0")
    assert (only.get("resolvedContext") or {}).get("intent") == _INTENT, (
        f"the typed transcription resolved context {only.get('resolvedContext')!r}, "
        f"expected intent {_INTENT!r}")
    assert _resolved((only.get("resolvedSlots") or {}).get(_SLOT)) == ["4"], (
        f"the typed transcription inferred slots {only.get('resolvedSlots')!r}, "
        f"expected {_SLOT}=4")

    audio = polly.synthesize_speech(Text=_SPOKEN, OutputFormat="pcm", SampleRate="8000",
                                    VoiceId="Joanna")["AudioStream"].read()
    spoken = lr.recognize_utterance(**target, sessionId=ctx.unique_name("spoken"),
                                    requestContentType=_PCM_TYPE,
                                    responseContentType="text/plain; charset=utf-8",
                                    inputStream=audio)
    state = json.loads(gzip.decompress(base64.b64decode(spoken["sessionState"])))
    heard = state.get("sessionAttributes") or {}
    assert heard.get("mode") == "Speech", (
        f"the hook saw input mode {heard.get('mode')!r} for audio, not Speech")
    ranked = json.loads(heard.get("transcripts", "null"))
    assert isinstance(ranked, list) and 1 <= len(ranked) <= 3, (
        f"speech reached the hook with {ranked!r}, expected one to three transcriptions")
    scores = [t.get("transcriptionConfidence") for t in ranked]
    assert all(isinstance(s, int | float) and 0.0 <= s <= 1.0 for s in scores), (
        f"transcription confidences are {scores!r}, expected numbers from 0 to 1")
    assert scores[0] == max(scores), f"the first transcription is not the top one: {scores!r}"
    top = ranked[0]
    assert (top.get("resolvedContext") or {}).get("intent") == _INTENT, (
        f"the top spoken transcription resolved context {top.get('resolvedContext')!r}, "
        f"expected intent {_INTENT!r}")
    inferred = _resolved((top.get("resolvedSlots") or {}).get(_SLOT))
    assert isinstance(inferred, list) and inferred and all(
        isinstance(v, str) and v.isdigit() for v in inferred), (
        f"the top spoken transcription inferred slots {top.get('resolvedSlots')!r}, "
        f"expected {_SLOT} resolved to a number")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
