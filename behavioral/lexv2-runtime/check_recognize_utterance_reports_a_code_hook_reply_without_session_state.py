"""recognize-utterance-reports-a-code-hook-reply-without-session-state."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recognize-utterance-reports-a-code-hook-reply-without-session-state"
GROUP = "code-hook"
SERVICES = ["lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BookRoom"
_PHRASES = ["book a room", "reserve a hotel room", "i need a room tonight"]
_TEXT = "book a room"
_STATELESS_MESSAGE = (
    "Invalid Lambda Response: Received invalid response from Lambda: Cannot construct instance "
    "of `IntentResponse`, problem: SessionState must not be null at [Source: UNKNOWN; byte "
    "offset: #UNKNOWN]"
)

# Fulfillment hook: a well-formed Close that echoes the reversed parcel token, or, when the
# session asks for it, a reply that omits the sessionState every Lex V2 response must carry.
_HOOK_SOURCE = '''
def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = state.get("sessionAttributes") or {}
    if attrs.get("hookReply") == "stateless":
        return {"messages": [{"contentType": "PlainText", "content": "stateless reply"}]}
    token = attrs.get("room", "")
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText", "content": "room " + token[::-1] + " confirmed"}],
    }
'''


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) fn is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _wait_for(read, wanted, label, budget_s=240):
    """Poll read() until it returns a member of wanted; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        seen = read()
        if seen in wanted:
            return seen
        assert seen != "Failed", f"{label} reached {seen!r}"
        time.sleep(2)
    raise AssertionError(f"{label} still {seen!r} after {budget_s}s, wanted {sorted(wanted)}")


def _role(ctx, service, label):
    """A tagged IAM role the given service principal may assume; deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _retry_on_role(create, label):
    """Call create() while a fresh role is not yet assumable (bounded, backing off)."""
    delay = 1.0
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{label}: the new role never became assumable: {last!r}")


def _hook(ctx):
    """The fulfillment function; it has no permissions, so it writes no log group."""
    lam = ctx.client("lambda")
    role_arn = _role(ctx, "lambda.amazonaws.com", "lexhook-fn")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    name = ctx.unique_name("sim2real-lexhook-")
    arn = _retry_on_role(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _delete_bot(lm, bot_id):
    """Delete the bot and wait until it is gone, so its role outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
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
    raise AssertionError(f"bot {bot_id} was still present 45s after DeleteBot")


def _bot_with_hook(ctx):
    """A built en_US bot whose one intent is fulfilled by the check's own function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _role(ctx, "lexv2.amazonaws.com", "lexhook-bot")
    fn_name, fn_arn = _hook(ctx)
    bot_name = ctx.unique_name("sim2real-lexhook-bot-")
    bot_id = _retry_on_role(lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], f"bot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _delete_bot(lm, b))
    _wait_for(lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _wait_for(lambda: lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                             localeId=_LOCALE)["botLocaleStatus"],
              {"NotBuilt"}, "locale")
    lm.create_intent(intentName=_INTENT, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                     sampleUtterances=[{"utterance": u} for u in _PHRASES],
                     fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _wait_for(lambda: lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                             localeId=_LOCALE)["botLocaleStatus"],
              {"Built"}, "locale build", budget_s=300)
    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"expected one DRAFT alias, got {len(aliases)}"
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=aliases[0]["botAliasId"])
    # Lex may invoke the function only from this bot's own alias.
    lam.add_permission(
        FunctionName=fn_name, StatementId="lexv2-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias['botAliasId']}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"], botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _wait_for(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias["botAliasId"])
              ["botAliasStatus"], {"Available"}, "alias")
    return bot_id, alias["botAliasId"]


def _pack(obj):
    """A RecognizeUtterance or PutSession header value: JSON, gzipped, then base64."""
    return base64.b64encode(gzip.compress(json.dumps(obj).encode("utf-8"))).decode("ascii")


def _unpack(header):
    """Decode a gzip-then-base64 response header back to JSON."""
    return json.loads(gzip.decompress(base64.b64decode(header)).decode("utf-8"))

@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """RecognizeUtterance whose fulfillment hook replies without sessionState is DependencyFailed.

    The identical text utterance with a well-formed hook reply is fulfilled with the hook's message.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    bot_id, alias_id = _bot_with_hook(ctx)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    token = ctx.unique_name("r")
    session = ctx.unique_name("sim2real-sess-")
    broken = {"hookReply": "stateless", "room": token}

    def say(attrs):
        return lr.recognize_utterance(
            **target, sessionId=session, requestContentType="text/plain; charset=utf-8",
            responseContentType="text/plain; charset=utf-8",
            sessionState=_pack({"sessionAttributes": attrs}), inputStream=_TEXT.encode("utf-8"))

    code, message = _refusal(lambda: say(broken))
    assert (code, message) == ("DependencyFailedException", _STATELESS_MESSAGE), (
        f"a hook reply without sessionState gave {code!r} {message!r}, expected "
        f"DependencyFailedException {_STATELESS_MESSAGE!r}"
    )
    after = lr.get_session(**target, sessionId=session)["sessionState"]
    assert "intent" not in after, (
        f"the refused utterance left intent {after.get('intent')!r} in the session; it must not "
        f"record an intent the hook never answered for"
    )
    assert after.get("sessionAttributes") == broken, (
        f"after the refused utterance the session attributes are "
        f"{after.get('sessionAttributes')!r}, expected the request's own {broken!r}"
    )

    # Positive control: the identical utterance on the same session, with a well-formed reply.
    fixed = {"hookReply": "close", "room": token}
    ok = say(fixed)
    expected = f"room {token[::-1]} confirmed"
    messages = [m["content"] for m in _unpack(ok["messages"])]
    assert messages == [expected], (
        f"the fulfilled utterance returned messages {messages!r}, expected only {expected!r}"
    )
    state = _unpack(ok["sessionState"])
    assert (state["intent"]["name"], state["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the control utterance ended in {state['intent']!r}"
    )
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert stored["intent"]["state"] == "Fulfilled", (
        f"GetSession after the control shows intent {stored.get('intent')!r}, expected Fulfilled"
    )
    assert stored["sessionAttributes"] == fixed, (
        f"GetSession after the control shows attributes {stored['sessionAttributes']!r}, "
        f"expected {fixed!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
