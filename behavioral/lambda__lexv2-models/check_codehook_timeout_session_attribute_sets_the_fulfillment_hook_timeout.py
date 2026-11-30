"""codehook-timeout-session-attribute-sets-the-fulfillment-hook-timeout."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codehook-timeout-session-attribute-sets-the-fulfillment-hook-timeout"
GROUP = "code-hook-timeout"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_INTENT = "BookTable"
_UTTERANCES = ["book a table", "reserve a table for dinner", "i need a table"]
_TEXT = "book a table"
_TIMEOUT_KEY = "x-amz-lex:codehook-timeout-ms"
# The function runs this long on every call: well under the 30 s default and the 20000 ms
# setting, well over the 1000 ms setting.
_HOOK_RUN_S = 8
_TIMED_OUT_REPLY = "The kitchen took too long to answer."
_FAILED_REPLY = "The kitchen could not take the booking."

# Fulfillment function: works for a fixed time, then closes the intent with its own message.
_FUNCTION_CODE = f'''
import time

def handler(event, context):
    time.sleep({_HOOK_RUN_S})
    intent = event["sessionState"]["intent"]
    return {{
        "sessionState": {{
            "dialogAction": {{"type": "Close"}},
            "intent": {{"name": intent["name"], "state": "Fulfilled"}},
        }},
        "messages": [{{"contentType": "PlainText", "content": "booked"}}],
    }}
'''


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found):
    """Run undo(); only the named not-found codes mean the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete log group name until reads consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _poll_status(ctx, read, done, what, floor_s=30.0):
    """Poll read() until it returns a value in done; a Failed status or the deadline raises."""
    deadline = time.monotonic() + max(floor_s, min(300.0, _time_left(ctx) - 90.0))
    status = None
    while time.monotonic() < deadline:
        status = read()
        if status in done:
            return status
        assert status != "Failed", f"{what} reached status {status!r}"
        time.sleep(2)
    raise AssertionError(f"{what} is still {status!r}; expected one of {sorted(done)}")


def _service_role(ctx, principal, label):
    """An IAM role only the given service principal may assume, with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _until_role_usable(ctx, create, what):
    """Call create(), retrying while the new role is not yet assumable by the service."""
    delay = 1.0
    message = ""
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            message = exc.response["Error"]["Message"]
        if _time_left(ctx) < 60:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} kept refusing its new role: {message!r}")


def _function(ctx):
    """The fulfillment function, deployed from in-memory source; it may write no logs."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "lexfn")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _FUNCTION_CODE)
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    arn = _until_role_usable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=30, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"CreateFunction {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(lm, bot_id):
    """Delete the bot, then wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"bot {bot_id} still described 50s after DeleteBot")


def _draft_alias(lm, bot_id):
    """The bot's one alias that serves its DRAFT version."""
    found, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        found.extend(a["botAliasId"] for a in page["botAliasSummaries"]
                     if a.get("botVersion") == "DRAFT")
        token = page.get("nextToken")
        if not token:
            return found


def _reply(text):
    """A response specification of one plain-text message."""
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "allowInterrupt": False}


def _bot(ctx, fn_name, fn_arn):
    """A built en_US bot whose intent is fulfilled by the function, with a timeout reply."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "lexbot")
    bot_name = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_id = _until_role_usable(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"],
        f"CreateBot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _poll_status(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _poll_status(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"NotBuilt"}, "locale")
    lm.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
        sampleUtterances=[{"utterance": u} for u in _UTTERANCES],
        fulfillmentCodeHook={"enabled": True, "postFulfillmentStatusSpecification": {
            "timeoutResponse": _reply(_TIMED_OUT_REPLY),
            "failureResponse": _reply(_FAILED_REPLY)}})
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _poll_status(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"Built"}, "locale build")
    aliases = _draft_alias(lm, bot_id)
    assert len(aliases) == 1, f"the bot lists {len(aliases)} DRAFT aliases, expected exactly one"
    alias_id = aliases[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _poll_status(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
                 ["botAliasStatus"], {"Available"}, "alias")
    return bot_id, alias_id


def _outcome(lr, target, attributes):
    """(intent state, message texts) of one turn in a fresh session with these attributes."""
    state = {"sessionAttributes": attributes} if attributes else {}
    turn = lr.recognize_text(**target, text=_TEXT, **({"sessionState": state} if state else {}))
    intent = turn["sessionState"].get("intent", {})
    assert intent.get("name") == _INTENT, (
        f"the turn resolved intent {intent!r}, expected {_INTENT!r}"
    )
    return intent.get("state"), [m.get("content") for m in turn.get("messages", [])]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The x-amz-lex:codehook-timeout-ms session attribute sets how long Lex waits for the hook.

    A hook that outlasts the set value takes the timeout path; a larger value lets it finish.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/context-mgmt-session-attribs.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    bot_id, alias_id = _bot(ctx, fn_name, fn_arn)

    def session():
        return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE,
                "sessionId": ctx.unique_name("s")}

    default = _outcome(lr, session(), {})
    assert default == ("Fulfilled", ["booked"]), (
        f"under the default timeout the turn ended {default!r}, expected the function's "
        f"Fulfilled close with its 'booked' message"
    )

    short = _outcome(lr, session(), {_TIMEOUT_KEY: "1000"})
    assert short == ("Failed", [_TIMED_OUT_REPLY]), (
        f"with {_TIMEOUT_KEY}=1000 the {_HOOK_RUN_S} s hook ended the turn {short!r}, expected "
        f"the intent Failed with the configured timeout reply {_TIMED_OUT_REPLY!r}"
    )

    long = _outcome(lr, session(), {_TIMEOUT_KEY: "20000"})
    assert long == ("Fulfilled", ["booked"]), (
        f"with {_TIMEOUT_KEY}=20000 the {_HOOK_RUN_S} s hook ended the turn {long!r}, expected "
        f"the function's Fulfilled close with its 'booked' message"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
