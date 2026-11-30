"""fulfillment-hook-without-lex-invoke-grant-rejected-until-granted."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-without-lex-invoke-grant-rejected-until-granted"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderCoffee"
_PHRASES = ["order a coffee", "i want a coffee", "get me a latte"]

# The fulfillment function closes the intent with a reply carrying the caller's "ticket".
_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["fulfilled"] = "yes"
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText",
                      "content": "brewed " + attrs.get("ticket", "<none>")}],
    }
'''

def _gone_ok(delete, *missing):
    """Run delete(); only the resource's own not-found codes are swallowed."""

    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _cap(ctx, wanted):
    """A wait bound that never outlives the check's own budget."""
    left = ctx.time_left()
    return wanted if left is None else max(15.0, min(wanted, left - 40.0))


def _until(ctx, read, accept, what, wanted_s):
    """Read until the value is in accept; a Failed status or the deadline raises."""
    limit = time.monotonic() + _cap(ctx, wanted_s)
    while True:
        value = read()
        if value in accept:
            return value
        assert value != "Failed", f"{what} went to Failed"
        if time.monotonic() > limit:
            raise AssertionError(f"{what} is {value!r}, never reached {sorted(accept)}")
        time.sleep(2)


def _service_role(ctx, principal, label):
    """A tagged role only the given service may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _while_role_settles(call, what):
    """Retry call() while IAM has not yet propagated a new role (10 tries, backing off)."""
    pause, detail = 1.0, ""
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            detail = exc.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was still refused: {detail!r}")


def _function(ctx):
    """The code hook; its role grants nothing, so it writes no log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "lexfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _SOURCE)
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    arn = _while_role_settles(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"CreateFunction {name}")
    ctx.on_cleanup(_gone_ok(lambda n=name: lam.delete_function(FunctionName=n),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """DeleteBot, then wait for it to be gone so the role it uses is deleted after it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + 50
    while time.monotonic() < limit:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described 50s after DeleteBot")


def _draft_alias(lm, bot_id):
    """The one alias Lex creates on the DRAFT version, read through ListBotAliases."""
    found, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        found += [a["botAliasId"] for a in page["botAliasSummaries"]
                  if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            return found


def _built_bot(ctx, lm, shape):
    """A built en_US DRAFT locale shaped by shape(where); returns the bot and its DRAFT alias."""
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "lexbot")
    bot_id = _while_role_settles(lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-lexhook-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot", 120)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"], {"NotBuilt"},
           "locale", 120)
    shape(where)
    lm.build_bot_locale(**where)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"], {"Built"},
           "locale build", 300)
    aliases = _draft_alias(lm, bot_id)
    assert len(aliases) == 1, f"the bot has {len(aliases)} DRAFT aliases, wanted 1"
    return bot_id, aliases[0]


def _point_alias_at(ctx, lm, bot_id, alias_id, fn_arn):
    """Make fn_arn the code hook of the alias's en_US locale and wait for the alias."""
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {
            "enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], {"Available"}, "alias", 120)


def _let_alias_invoke(ctx, lam, fn_name, bot_id, alias_id):
    """Grant lambda:InvokeFunction to Lex for this one bot alias only."""
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-alias-invoke", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")


def _coffee_intent(lm, where):
    """OrderCoffee: no slots, fulfilled by the alias's code hook."""
    lm.create_intent(**where, intentName=_INTENT,
                     sampleUtterances=[{"utterance": u} for u in _PHRASES],
                     fulfillmentCodeHook={"enabled": True})


def _refusal(call):
    """(code, message) of the error call() raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the turn was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A fulfillment hook whose function grants Lex no invoke permission fails the turn with
    DependencyFailedException and stores nothing; after the grant the same turn is fulfilled.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    lam = ctx.client("lambda")

    fn_name, fn_arn = _function(ctx)
    bot_id, alias_id = _built_bot(ctx, lm, lambda where: _coffee_intent(lm, where))
    _point_alias_at(ctx, lm, bot_id, alias_id, fn_arn)

    runtime = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    ticket = ctx.unique_name("t")
    session = ctx.unique_name("s-")
    turn = {**runtime, "sessionId": session, "text": _PHRASES[0],
            "sessionState": {"sessionAttributes": {"ticket": ticket}}}

    refused = _refusal(lambda: lr.recognize_text(**turn))
    alias_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}"
    assert refused == (
        "DependencyFailedException",
        f"Invalid Bot Configuration: Access denied while invoking lambda function {fn_arn} "
        f"from {alias_arn}. Please check the policy on this function.",
    ), f"a turn whose hook Lex may not invoke was answered {refused!r}"
    held = lr.get_session(**runtime, sessionId=session)["sessionState"]
    assert held.get("sessionAttributes") == {"ticket": ticket}, (
        f"after the refused turn the session holds {held.get('sessionAttributes')!r}, expected "
        f"only the caller's ticket and nothing the function writes"
    )
    assert "intent" not in held, f"the refused turn left an intent in the session: {held!r}"

    _let_alias_invoke(ctx, lam, fn_name, bot_id, alias_id)
    # The new resource policy may take a moment to apply; wait through the same refusal only.
    served, pause = None, 1.0
    for _ in range(8):
        try:
            served = lr.recognize_text(**turn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyFailedException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert served is not None, "the turn was still refused after Lex was granted invoke"
    said = [m.get("content") for m in served.get("messages", [])]
    assert said == [f"brewed {ticket}"], f"the granted turn answered {said!r}"
    state = served["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the granted turn ended in {state['intent']!r}, expected {_INTENT} Fulfilled"
    )
    stored = lr.get_session(**runtime, sessionId=session)["sessionState"]
    assert stored["sessionAttributes"] == {"ticket": ticket, "fulfilled": "yes"}, (
        f"GetSession reads {stored['sessionAttributes']!r} after the granted turn"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
