"""fulfillment-code-hook-is-called-only-while-active."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-code-hook-is-called-only-while-active"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_LIVE = "RenewPermit"
_LIVE_PHRASES = ["renew my parking permit", "i need to renew my permit", "permit renewal"]
_IDLE = "ReportPothole"
_IDLE_PHRASES = ["report a pothole", "there is a pothole on my street", "pothole report"]
_BUILD_WAIT_S = 300
_READY_WAIT_S = 120

# The function signs every fulfillment with the reversed ticket the caller passed as a request
# attribute, so a reply carrying it can only come from an invocation of this function.
_FUNCTION_CODE = '''
def handler(event, context):
    ticket = (event.get("requestAttributes") or {}).get("ticket", "")
    name = event["sessionState"]["intent"]["name"]
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": name, "state": "Fulfilled"},
        },
        "messages": [{"contentType": "PlainText", "content": name + " settled " + ticket[::-1]}],
    }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _allowance(ctx, cap_s):
    """Seconds a wait may take: its cap, cut to what the runner leaves, never under 15 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 45.0))


def _settle(ctx, read, goal, what, cap_s):
    """Read until read() returns goal; a Failed status or the allowance running out raises."""
    stop = time.monotonic() + _allowance(ctx, cap_s)
    while True:
        value = read()
        if value == goal:
            return
        assert value != "Failed", f"{what} went to Failed while waiting for {goal!r}"
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} was {value!r}, never {goal!r}")
        time.sleep(2)


def _while_role_settles(ctx, call, what):
    """Run call(), retrying with backoff while IAM has not yet propagated a new role."""
    pause = 1.0
    stop = time.monotonic() + _allowance(ctx, 60.0)
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidParameterValueException", "ValidationException"):
                raise
            detail = f"{code}: {exc.response['Error']['Message']}"
        if time.monotonic() >= stop:
            break
        time.sleep(pause)
        pause = min(2 * pause, 8.0)
    raise AssertionError(f"{what} kept failing on the fresh role: {detail}")


def _service_role(ctx, principal, stem):
    """An empty role only the given service may assume, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_bot(ctx, models, bot_id):
    """Delete the bot (its locale, intents and test alias with it) and wait until it is gone."""
    try:
        models.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 90
    while time.monotonic() < stop:
        try:
            models.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described 90 s after DeleteBot")


def _intent_spec(name, phrases, active):
    return {"intentName": name, "sampleUtterances": [{"utterance": p} for p in phrases],
            "fulfillmentCodeHook": {"enabled": True, "active": active}}


def _build(ctx, models, bot_id):
    models.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _settle(ctx, lambda: models.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        "Built", "the locale build", _BUILD_WAIT_S)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A fulfillment code hook marked inactive is not called; once marked active, it fulfills.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lam = ctx.client("lambda")
    models = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")

    fn_role = _service_role(ctx, "lambda.amazonaws.com", "permitfn")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "permitbot")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("permit.py", _FUNCTION_CODE)
    fn_name = ctx.unique_name("sim2real-xsvc-permitfn-")
    fn_arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="permit.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot_name = ctx.unique_name("sim2real-xsvc-permitbot-")
    bot_id = _while_role_settles(ctx, lambda: models.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, models, b))
    _settle(ctx, lambda: models.describe_bot(botId=bot_id)["botStatus"], "Available", "the bot",
            _READY_WAIT_S)
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    models.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _settle(ctx, lambda: models.describe_bot_locale(**draft)["botLocaleStatus"], "NotBuilt",
            "the new locale", _READY_WAIT_S)
    models.create_intent(**draft, **_intent_spec(_LIVE, _LIVE_PHRASES, True))
    idle_id = models.create_intent(**draft, **_intent_spec(_IDLE, _IDLE_PHRASES, False))["intentId"]
    _build(ctx, models, bot_id)

    test_aliases, token = [], {}
    while True:
        page = models.list_bot_aliases(botId=bot_id, **token)
        test_aliases += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        token = {"nextToken": page["nextToken"]}
    assert len(test_aliases) == 1, f"the bot has {len(test_aliases)} DRAFT aliases, expected 1"
    alias_id = test_aliases[0]["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    models.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=test_aliases[0]["botAliasName"],
        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {"enabled": True,
            "codeHookSpecification": {"lambdaCodeHook": {
                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: models.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
            ["botAliasStatus"], "Available", "the test alias", _READY_WAIT_S)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    # Twin control: the active intent's turn is fulfilled by the function, signed with its ticket.
    live_ticket = ctx.unique_name("t")
    live = runtime.recognize_text(**target, sessionId=ctx.unique_name("sim2real-sess-"),
                                  text=_LIVE_PHRASES[0], requestAttributes={"ticket": live_ticket})
    live_says = [m["content"] for m in live.get("messages", [])]
    assert live_says == [f"{_LIVE} settled {live_ticket[::-1]}"], (
        f"the active hook's turn said {live_says!r}, expected only the function's signed reply"
    )
    assert live["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"the active hook's turn ended {live['sessionState']['intent']!r}, expected Fulfilled"
    )

    idle_ticket = ctx.unique_name("t")
    idle_session = ctx.unique_name("sim2real-sess-")
    idle = runtime.recognize_text(**target, sessionId=idle_session, text=_IDLE_PHRASES[0],
                                  requestAttributes={"ticket": idle_ticket})
    assert idle.get("messages") is None, (
        f"an inactive fulfillment hook's turn returned messages {idle['messages']!r}; the "
        f"function must not have been called"
    )
    idle_intent = idle["sessionState"]["intent"]
    assert (idle_intent["name"], idle_intent["state"]) == (_IDLE, "ReadyForFulfillment"), (
        f"the inactive hook's turn ended {idle_intent!r}, expected {_IDLE} ReadyForFulfillment"
    )
    stored = runtime.get_session(**target, sessionId=idle_session)["sessionState"]["intent"]
    assert (stored["name"], stored["state"]) == (_IDLE, "ReadyForFulfillment"), (
        f"GetSession after the inactive hook's turn shows {stored!r}, expected {_IDLE} "
        f"ReadyForFulfillment"
    )

    # Mark the same hook active, rebuild, and the identical turn is now fulfilled by the function.
    models.update_intent(**draft, intentId=idle_id, **_intent_spec(_IDLE, _IDLE_PHRASES, True))
    _build(ctx, models, bot_id)
    woken_ticket = ctx.unique_name("t")
    woken = runtime.recognize_text(**target, sessionId=ctx.unique_name("sim2real-sess-"),
                                   text=_IDLE_PHRASES[0], requestAttributes={"ticket": woken_ticket})
    woken_says = [m["content"] for m in woken.get("messages", [])]
    assert woken_says == [f"{_IDLE} settled {woken_ticket[::-1]}"], (
        f"after the hook was marked active the turn said {woken_says!r}, expected the "
        f"function's signed reply"
    )
    assert woken["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"after the hook was marked active the turn ended {woken['sessionState']['intent']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
