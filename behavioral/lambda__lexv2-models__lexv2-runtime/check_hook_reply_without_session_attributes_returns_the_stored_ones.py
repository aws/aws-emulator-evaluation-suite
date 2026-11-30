"""hook-reply-without-session-attributes-returns-the-stored-ones."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hook-reply-without-session-attributes-returns-the-stored-ones"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "WaterPlants"
_PHRASES = ["water my plants", "please water the plants", "time to water the garden"]
_TEXT = "water my plants"
_BUILD_WAIT_S = 300
_READY_WAIT_S = 120

# The fulfillment hook reports the attributes it was handed in its message, then, per the
# caller's "reply" request attribute, echoes them, leaves them out, or replaces them.
_FUNCTION_CODE = '''
import json

def handler(event, context):
    state = event["sessionState"]
    handed = state.get("sessionAttributes") or {}
    reply = (event.get("requestAttributes") or {}).get("reply")
    out = {"dialogAction": {"type": "Close"},
           "intent": {"name": state["intent"]["name"], "state": "Fulfilled"}}
    if reply == "echo":
        out["sessionAttributes"] = handed
    elif reply == "replace":
        out["sessionAttributes"] = {"rotated": "".join(sorted(handed.values()))[::-1]}
    return {"sessionState": out,
            "messages": [{"contentType": "PlainText", "content": json.dumps(handed, sort_keys=True)}]}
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A turn sent without session attributes hands the hook the stored ones; a hook reply with no
    session attributes returns the stored ones to the caller, and one carrying some replaces them.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/context-mgmt-session-attribs.html
    """
    lam = ctx.client("lambda")
    models = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")

    fn_role = _service_role(ctx, "lambda.amazonaws.com", "plantfn")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "plantbot")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("plants.py", _FUNCTION_CODE)
    fn_name = ctx.unique_name("sim2real-xsvc-plantfn-")
    fn_arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="plants.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot_name = ctx.unique_name("sim2real-xsvc-plantbot-")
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
    models.create_intent(**draft, intentName=_INTENT,
                         sampleUtterances=[{"utterance": p} for p in _PHRASES],
                         fulfillmentCodeHook={"enabled": True, "active": True})
    models.build_bot_locale(**draft)
    _settle(ctx, lambda: models.describe_bot_locale(**draft)["botLocaleStatus"], "Built",
            "the locale build", _BUILD_WAIT_S)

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
    session = ctx.unique_name("sim2real-sess-")
    seeded = {"bed": ctx.unique_name("b"), "pot": ctx.unique_name("p")}

    first = runtime.recognize_text(**target, sessionId=session, text=_TEXT,
                                   sessionState={"sessionAttributes": seeded},
                                   requestAttributes={"reply": "echo"})
    assert first["sessionState"]["sessionAttributes"] == seeded, (
        f"the seeding turn returned attributes {first['sessionState']['sessionAttributes']!r}, "
        f"expected the echoed {seeded!r}"
    )

    # No sessionState in the request and none in the hook's reply: the stored attributes stand.
    bare = runtime.recognize_text(**target, sessionId=session, text=_TEXT,
                                  requestAttributes={"reply": "omit"})
    handed = [json.loads(m["content"]) for m in bare.get("messages", [])]
    assert handed == [seeded], (
        f"the hook reported being handed {handed!r}, expected the stored attributes {seeded!r}"
    )
    assert bare["sessionState"].get("sessionAttributes") == seeded, (
        f"a hook reply without session attributes returned "
        f"{bare['sessionState'].get('sessionAttributes')!r}, expected the stored {seeded!r}"
    )
    assert bare["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"the turn without attributes ended {bare['sessionState']['intent']!r}, expected Fulfilled"
    )
    kept = runtime.get_session(**target, sessionId=session)["sessionState"]
    assert kept.get("sessionAttributes") == seeded, (
        f"GetSession after that turn holds {kept.get('sessionAttributes')!r}, expected {seeded!r}"
    )

    # Contrast: a reply that does carry attributes replaces the stored set with its own.
    rotated = {"rotated": "".join(sorted(seeded.values()))[::-1]}
    swapped = runtime.recognize_text(**target, sessionId=session, text=_TEXT,
                                     requestAttributes={"reply": "replace"})
    assert swapped["sessionState"].get("sessionAttributes") == rotated, (
        f"a hook reply carrying attributes returned "
        f"{swapped['sessionState'].get('sessionAttributes')!r}, expected the hook's {rotated!r}"
    )
    last = runtime.get_session(**target, sessionId=session)["sessionState"]
    assert last.get("sessionAttributes") == rotated, (
        f"GetSession after the replacing turn holds {last.get('sessionAttributes')!r}, expected "
        f"{rotated!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
