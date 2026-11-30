"""code-hook-event-carries-message-version-one."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-carries-message-version-one"
GROUP = "lambda-code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

LOCALE = "en_US"
INTENT = "BookMeetingRoom"
UTTERANCES = ['book a meeting room', 'reserve a meeting room', 'i need a meeting room']
SAY = "book a meeting room"

# The function reports, as its Close message, the event fields that identify the invocation.
FUNCTION_CODE = '''
import json


def handler(event, context):
    bot = event["bot"]
    seen = {
        "messageVersion": event.get("messageVersion"),
        "invocationSource": event.get("invocationSource"),
        "sessionId": event.get("sessionId"),
        "inputTranscript": event.get("inputTranscript"),
        "bot": [bot.get("id"), bot.get("aliasId"), bot.get("localeId"), bot.get("version")],
        "intent": event["sessionState"]["intent"]["name"],
    }
    return {
        "sessionState": {"dialogAction": {"type": "Close"},
                         "intent": {"name": event["sessionState"]["intent"]["name"],
                                    "state": "Fulfilled"}},
        "messages": [{"contentType": "PlainText", "content": json.dumps(seen, sort_keys=True)}],
    }
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _undo(fn, *gone_codes):
    """Run fn() at cleanup; only the named not-found codes mean the resource is already gone."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _refused(call):
    """(code, message) of the ClientError call() raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, want, what, budget_s):
    """Poll read() every 2 s until it returns want; a Failed status or the deadline raises."""
    end = time.monotonic() + budget_s
    value = None
    while time.monotonic() < end:
        value = read()
        if value == want:
            return value
        assert value != "Failed", f"{what} reached Failed"
        time.sleep(2)
    raise AssertionError(f"{what} never reached {want!r} within {budget_s:.0f}s; last {value!r}")


def _assumable(create, what, ctx):
    """Retry create() while a just-created role is not yet assumable by the service."""
    pause = 1.0
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            reason = exc.response["Error"]["Message"]
        if _time_left(ctx) < 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was never accepted: {reason!r}")


def _service_role(ctx, principal, stem):
    """A role only the given service principal may assume, carrying no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The code hook; its role has no permissions, so the function writes no logs."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("hook.py", FUNCTION_CODE)
    name = ctx.unique_name("sim2real-xsvc-hook-")
    arn = _assumable(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}", ctx)
    ctx.on_cleanup(_undo(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(lm, bot_id, ctx):
    """Delete the bot once no version build holds it, then wait until it no longer describes."""
    end = time.monotonic() + max(60.0, min(240.0, _time_left(ctx) - 10))
    deleted = False
    while time.monotonic() < end:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        # DeleteBot is refused while a version is still being created from the draft.
        if not deleted and status not in ("Versioning", "Creating"):
            try:
                lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            deleted = True
        time.sleep(2)
    raise AssertionError(f"bot {bot_id} still describes after DeleteBot")


def _version_status(lm, bot_id, version):
    """The version's status, or None while a just-created version does not describe yet."""
    try:
        return lm.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _published_bot(ctx):
    """A bot version 1 behind a new alias whose en_US code hook is the check's function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    fn_name, fn_arn = _function(ctx)
    budget = max(60.0, min(300.0, _time_left(ctx) / 3))

    bot_id = _assumable(lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "CreateBot", ctx)
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b, ctx))
    _until(lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           "Available", "bot", budget)

    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": LOCALE}
    _until(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"],
           "NotBuilt", "locale", budget)
    lm.create_intent(**draft, intentName=INTENT,
                     sampleUtterances=[{"utterance": u} for u in UTTERANCES],
                     fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(**draft)
    _until(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], "Built",
           "locale build", budget)

    version = lm.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={LOCALE: {"sourceBotVersion": "DRAFT"}}
    )["botVersion"]
    _until(lambda: _version_status(lm, bot_id, version),
           "Available", "bot version", budget)

    alias_id = lm.create_bot_alias(
        botId=bot_id, botAliasName=ctx.unique_name("sim2real-xsvc-live-"), botVersion=version,
        botAliasLocaleSettings={LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
        tags={"sim2real": CHECK})["botAliasId"]
    # Only this alias of this bot may invoke the function.
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-alias-invoke", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    _until(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           "Available", "alias", budget)
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": LOCALE}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lex V2 fulfillment code hook is invoked with messageVersion 1.0 and this turn's identity.

    The event names the session, transcript, bot, alias, locale and published version of the turn.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _published_bot(ctx)
    session = ctx.unique_name("sim2real-conv-")

    turn = lr.recognize_text(**target, sessionId=session, text=SAY)
    contents = [m.get("content") for m in turn.get("messages", [])]
    assert len(contents) == 1, f"the fulfilled turn returned messages {turn.get('messages')!r}"
    seen = json.loads(contents[0])
    assert seen["messageVersion"] == "1.0", (
        f"the code hook event carried messageVersion {seen['messageVersion']!r}, expected '1.0'"
    )
    assert seen["invocationSource"] == "FulfillmentCodeHook", (
        f"the hook was invoked as {seen['invocationSource']!r}, expected FulfillmentCodeHook"
    )
    assert (seen["sessionId"], seen["inputTranscript"], seen["intent"]) == (session, SAY, INTENT), (
        f"the event named session/transcript/intent {seen['sessionId']!r} "
        f"{seen['inputTranscript']!r} {seen['intent']!r}, expected the turn's own"
    )
    expected_bot = [target["botId"], target["botAliasId"], LOCALE, "1"]
    assert seen["bot"] == expected_bot, (
        f"the event named bot id/alias/locale/version {seen['bot']!r}, expected {expected_bot!r}"
    )
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert (stored["intent"]["name"], stored["intent"]["state"]) == (INTENT, "Fulfilled"), (
        f"GetSession after the hook's Close reads intent {stored.get('intent')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
