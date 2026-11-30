"""fulfilled-intent-output-context-reaches-next-code-hook-event."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfilled-intent-output-context-reaches-next-code-hook-event"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_TEST_ALIAS = "TSTALIASID"
_CONTEXT = "routeChosen"
_STILL_BUILDING = {"Creating", "Building", "Processing", "ReadyExpressTesting", "NotBuilt"}

# The handler writes the contexts Lex put in its event into a session attribute, so the record
# exists only if the function ran and only holds what its own event carried.
_HANDLER = '''
import json

def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    got = []
    for item in state.get("activeContexts") or []:
        ttl = item.get("timeToLive") or {}
        got.append({
            "name": item.get("name"),
            "turns": ttl.get("turnsToLive"),
            "seconds": ttl.get("timeToLiveInSeconds"),
        })
    attrs["hook_contexts"] = json.dumps(got)
    attrs["hook_label"] = str(event.get("invocationLabel"))
    intent = dict(state.get("intent") or {})
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {
            "sessionAttributes": attrs,
            "dialogAction": {"type": "Close"},
            "intent": intent,
        },
        "messages": [{"contentType": "PlainText", "content": "Route read."}],
    }
'''


def _budget(ctx, cap: float, floor: float = 20.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 30.0))


def _until(ctx, read, ready, cap: float, what: str):
    """Read until ``ready(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read was {value!r}")
        time.sleep(2)


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _clear_log_group(ctx, logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + _budget(ctx, 60.0, floor=10.0)
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} kept reappearing after deletes")
        time.sleep(2)


def _role(ctx, iam, service: str, label: str, inline: dict | None) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="speech", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_gone(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="speech"), "NoSuchEntity"))
    return arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _clear_log_group(ctx, logs, f"/aws/lambda/{n}"))
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s != "Pending", 120.0, "the function to leave Pending")
    return arn


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _budget(ctx, 120.0, floor=15.0)
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bot still describes after its delete")
        time.sleep(2)


def _bot(ctx, lex, role_arn: str) -> str:
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lex, b))
    status = _until(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s not in ("Creating",), 180.0, "the bot to become available")
    assert status == "Available", f"bot settled at {status!r}, expected 'Available'"
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(ctx, lambda: lex.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s != "Creating", 180.0, "the locale to be created")
    return bot_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """The output context an intent activates on reaching fulfilment is in the
    sessionState.activeContexts of the next turn's Lambda code hook event, and absent from that
    event in a fresh session.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/context-mgmt-active-context.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    lex, rt = ctx.client("lexv2-models"), ctx.client("lexv2-runtime")

    speech = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}]}
    lex_role = _role(ctx, iam, "lexv2.amazonaws.com", "lexbot", speech)
    fn_role = _role(ctx, iam, "lambda.amazonaws.com", "lexfn", None)
    fn_arn = _function(ctx, lam, logs, fn_role)
    bot_id = _bot(ctx, lex, lex_role)

    # The first intent runs no code hook; reaching fulfilment activates the output context.
    lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName="ChooseRoute",
        sampleUtterances=[{"utterance": "choose the coastal route"},
                          {"utterance": "pick the coastal route"}],
        outputContexts=[{"name": _CONTEXT, "timeToLiveInSeconds": 300, "turnsToLive": 5}],
    )
    hook = {"active": True, "enableCodeHookInvocation": True, "invocationLabel": "routeRead",
            "postCodeHookSpecification": {}}
    lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName="ReadRoute",
        sampleUtterances=[{"utterance": "what route am I on"},
                          {"utterance": "tell me my current route"}],
        dialogCodeHook={"enabled": True},
        initialResponseSetting={"codeHook": hook},
    )
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(ctx, lambda: lex.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s not in _STILL_BUILDING, 600.0, "the locale build")
    assert built == "Built", f"locale build ended {built!r}, expected 'Built'"

    alias_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{_TEST_ALIAS}"
    lam.add_permission(FunctionName=fn_arn, StatementId="lex-test-alias",
                       Action="lambda:InvokeFunction", Principal="lexv2.amazonaws.com",
                       SourceArn=alias_arn)
    lex.update_bot_alias(
        botId=bot_id, botAliasId=_TEST_ALIAS, botAliasName="TestBotAlias", botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _until(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_TEST_ALIAS)
           ["botAliasStatus"], lambda s: s == "Available", 120.0, "the test alias update")

    def say(session: str, text: str) -> dict:
        return rt.recognize_text(botId=bot_id, botAliasId=_TEST_ALIAS, localeId=_LOCALE,
                                 sessionId=session, text=text)

    # Control: a fresh session reaches the hook with no such context.
    fresh = say(ctx.unique_name("f"), "what route am I on")["sessionState"]
    fresh_attrs = fresh.get("sessionAttributes") or {}
    assert fresh_attrs.get("hook_label") == "routeRead", (
        f"the control turn shows no code hook run: {fresh_attrs!r}")
    fresh_names = [c["name"] for c in json.loads(fresh_attrs["hook_contexts"])]
    assert _CONTEXT not in fresh_names, (
        f"a fresh session's hook event already held {_CONTEXT!r}: {fresh_names!r}")

    session = ctx.unique_name("s")
    first = say(session, "choose the coastal route")["sessionState"]
    assert first["intent"]["name"] == "ChooseRoute", (
        f"first turn matched {first['intent'].get('name')!r}, expected 'ChooseRoute'")
    # With no fulfillment code hook the closed intent reports ReadyForFulfillment.
    assert first["intent"].get("state") == "ReadyForFulfillment", (
        f"first turn left the intent {first['intent'].get('state')!r}, "
        "expected 'ReadyForFulfillment'")
    assert "hook_label" not in (first.get("sessionAttributes") or {}), (
        f"the hook ran on an intent with no code hook: {first.get('sessionAttributes')!r}")
    live = [c["name"] for c in first.get("activeContexts") or []]
    assert live == [_CONTEXT], f"after fulfilment the active contexts were {live!r}"

    second = say(session, "what route am I on")["sessionState"]
    attrs = second.get("sessionAttributes") or {}
    assert attrs.get("hook_label") == "routeRead", (
        f"the second turn shows no code hook run: {attrs!r}")
    got = json.loads(attrs["hook_contexts"])
    match = [c for c in got if c["name"] == _CONTEXT]
    assert len(match) == 1, f"hook event active contexts were {got!r}, expected {_CONTEXT!r}"
    turns, seconds = match[0]["turns"], match[0]["seconds"]
    assert isinstance(turns, int) and 1 <= turns <= 5, (
        f"context turnsToLive in the hook event was {turns!r}, expected 1..5")
    assert isinstance(seconds, int) and 0 < seconds <= 300, (
        f"context timeToLiveInSeconds in the hook event was {seconds!r}, expected 1..300")
    assert second["intent"]["state"] == "Fulfilled", (
        f"the hook's Close left the intent {second['intent'].get('state')!r}, expected Fulfilled")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
