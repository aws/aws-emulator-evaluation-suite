"""code-hook-reply-with-untyped-dialog-action-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-reply-with-untyped-dialog-action-is-rejected"
GROUP = "lambda-code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

LOCALE = "en_US"
INTENT = "RenewLibraryCard"
UTTERANCES = ["renew my library card", "i want to renew my card", "renew the card please"]
SAY = "renew my library card"
# Lex's own wording ahead of the parser's account of what it could not read.
INVALID_REPLY = "Invalid Lambda Response: Received invalid response from Lambda: "

# One function answers every fulfillment turn: a dialogAction lacking its type when the request
# asks for "untyped", otherwise a Close whose message spells the caller's ticket backwards.
FUNCTION_CODE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = state.get("sessionAttributes") or {}
    intent = {"name": state["intent"]["name"], "state": "Fulfilled"}
    if attrs.get("reply") == "untyped":
        return {"sessionState": {"dialogAction": {}, "intent": intent}}
    return {
        "sessionState": {"dialogAction": {"type": "Close"}, "intent": intent},
        "messages": [{"contentType": "PlainText",
                      "content": "renewed " + attrs.get("ticket", "")[::-1]}],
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A code hook reply whose dialogAction carries no type fails the turn and fulfils nothing.

    The identical turn answered with a typed Close dialogAction is fulfilled with the hook's text.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _published_bot(ctx)
    ticket = ctx.unique_name("t")
    session = ctx.unique_name("sim2real-conv-")
    untyped = {"reply": "untyped", "ticket": ticket}

    code, message = _refused(lambda: lr.recognize_text(
        **target, sessionId=session, text=SAY, sessionState={"sessionAttributes": untyped}))
    lead, detail = message[:len(INVALID_REPLY)], message[len(INVALID_REPLY):]
    assert (code, lead) == ("DependencyFailedException", INVALID_REPLY), (
        f"a dialogAction without a type was answered {(code, message)!r}, expected "
        f"DependencyFailedException with a message starting {INVALID_REPLY!r}"
    )
    assert "type" in detail, f"the refusal {message!r} does not name the missing type"
    held = lr.get_session(**target, sessionId=session)["sessionState"]
    assert (held.get("intent") or {}).get("state") != "Fulfilled", (
        f"the refused turn left the session holding a fulfilled intent: {held!r}"
    )

    typed = {"reply": "close", "ticket": ticket}
    done = lr.recognize_text(**target, sessionId=session, text=SAY,
                             sessionState={"sessionAttributes": typed})
    want = f"renewed {ticket[::-1]}"
    assert [m.get("content") for m in done.get("messages", [])] == [want], (
        f"the typed reply produced messages {done.get('messages')!r}, expected only {want!r}"
    )
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert (stored["intent"]["name"], stored["intent"]["state"],
            stored["dialogAction"]["type"]) == (INTENT, "Fulfilled", "Close"), (
        f"after the typed reply the session reads {stored!r}, expected {INTENT} Fulfilled by Close"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
