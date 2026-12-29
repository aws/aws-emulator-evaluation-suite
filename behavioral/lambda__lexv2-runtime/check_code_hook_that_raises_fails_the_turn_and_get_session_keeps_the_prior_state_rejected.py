"""code-hook-that-raises-fails-the-turn-and-get-session-keeps-the-prior-state-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-that-raises-fails-the-turn-and-get-session-keeps-the-prior-state-rejected"
GROUP = "error-propagation"
SERVICES = ["lambda", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "RenewPermit"
_PHRASES = ["renew my permit", "i need to renew a permit", "permit renewal please"]
_PROMPT = "Which permit number?"

# The dialog hook raises when the caller asks it to; otherwise it stamps the caller's token.
_HOOK = '''
def handler(event, context):
    asked = event.get("requestAttributes") or {}
    if asked.get("mode") == "raise":
        raise RuntimeError("hook asked to fail")
    state = event["sessionState"]
    intent = state["intent"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["stamp"] = asked.get("token", "")
    return {
        "sessionState": {
            "sessionAttributes": attrs,
            "dialogAction": {"type": "ElicitSlot", "slotToElicit": "Permit"},
            "intent": {"name": intent["name"], "slots": intent.get("slots"),
                       "state": "InProgress"},
        },
        "messages": [{"contentType": "PlainText", "content": "stamped " + attrs["stamp"]}],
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


def _refusal(call):
    """(code, message, request id) of the error call() raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"].get("RequestId", ""))
    raise AssertionError(f"the turn was expected to fail but returned {result!r}")


def _stored(lr, where, session):
    """The dialog action, intent, session attributes and messages GetSession holds."""
    got = lr.get_session(**where, sessionId=session)
    state = got["sessionState"]
    intent = state.get("intent") or {}
    return {
        "dialogAction": state.get("dialogAction"),
        "intent": {k: intent.get(k) for k in ("name", "state", "slots")},
        "sessionAttributes": state.get("sessionAttributes") or {},
        "messages": [m.get("content") for m in got.get("messages", [])],
    }


def _expected(stamp):
    """What GetSession holds after a turn the hook stamped with ``stamp``."""
    return {
        "dialogAction": {"type": "ElicitSlot", "slotToElicit": "Permit"},
        "intent": {"name": _INTENT, "state": "InProgress", "slots": {"Permit": None}},
        "sessionAttributes": {"stamp": stamp},
        "messages": [f"stamped {stamp}"],
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dialog code hook that raises fails the turn with DependencyFailedException and leaves the
    session GetSession reads unchanged; the same turn succeeds and is stored once the hook returns.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_runtime_RecognizeText.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_runtime_GetSession.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")

    fn_role = _service_role(ctx, "lambda.amazonaws.com", "permit-fn")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    fn = ctx.unique_name("sim2real-xsvc-permit-")
    ctx.on_cleanup(lambda n=fn: _clear_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _with_new_role(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="hook.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "InvalidParameterValueException", "Lambda")
    ctx.on_cleanup(_undo(lambda n=fn: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
              {"Active"}, "function state")

    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "permit-bot")
    bot_id = _with_new_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-permit-bot-"), roleArn=bot_role,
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
    slot_id = lm.create_slot(**loc, intentId=intent_id, slotName="Permit",
                             slotTypeId="AMAZON.AlphaNumeric",
                             valueElicitationSetting={
                                 "slotConstraint": "Required",
                                 "promptSpecification": {"maxRetries": 1, "messageGroups": [
                                     {"message": {"plainTextMessage": {"value": _PROMPT}}}]}},
                             )["slotId"]
    lm.update_intent(**loc, intentId=intent_id, intentName=_INTENT, sampleUtterances=samples,
                     dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}])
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
    session = ctx.unique_name("permit-")
    first, later = "tk" + uuid.uuid4().hex[:8], "tk" + uuid.uuid4().hex[:8]

    lr.recognize_text(**where, sessionId=session, text=_PHRASES[0],
                      requestAttributes={"mode": "stamp", "token": first})
    before = _stored(lr, where, session)
    assert before == _expected(first), f"GetSession after the first turn: {before!r}"

    code, message, request_id = _refusal(lambda: lr.recognize_text(
        **where, sessionId=session, text=_PHRASES[1],
        requestAttributes={"mode": "raise", "token": later}))
    expected = (
        "Invalid Lambda Response: Your request to Amazon Lex couldn't be completed. Lambda "
        f"function {fn_arn} encountered a problem while processing Amazon Lex request "
        f"{request_id}. The error message from the Lambda function is Unhandled. Check the "
        "Lambda function log for error details, then try your request again after fixing the "
        "error.")
    assert (code, message) == ("DependencyFailedException", expected), (
        f"a turn whose hook raised was refused with {(code, message)!r}")
    kept = _stored(lr, where, session)
    assert kept == before, f"GetSession after the failed turn holds {kept!r}, before it {before!r}"

    lr.recognize_text(**where, sessionId=session, text=_PHRASES[1],
                      requestAttributes={"mode": "stamp", "token": later})
    after = _stored(lr, where, session)
    assert after == _expected(later), f"GetSession after the retried turn: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
