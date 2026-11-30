"""code-hook-event-names-dialog-then-fulfillment-source."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-names-dialog-then-fulfillment-source"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

LOCALE = "en_US"
INTENT = "ReserveTable"
SLOT = "Guests"
UTTERANCES = ["reserve a table", "book a table for dinner", "I need a table"]

# Each invocation appends the invocationSource Lex sent to a session attribute, so the
# caller reads back the exact order of hook calls; the dialog hook always delegates.
FUNCTION_CODE = '''
def handler(event, context):
    source = event["invocationSource"]
    state = dict(event["sessionState"])
    attrs = dict(state.get("sessionAttributes") or {})
    trail = attrs.get("trail", "")
    attrs["trail"] = (trail + "," if trail else "") + source
    state["sessionAttributes"] = attrs
    if source == "DialogCodeHook":
        state["dialogAction"] = {"type": "Delegate"}
        return {"sessionState": state}
    intent = dict(state["intent"])
    guests = intent["slots"]["Guests"]["value"]["interpretedValue"]
    intent["state"] = "Fulfilled"
    state["intent"] = intent
    state["dialogAction"] = {"type": "Close"}
    return {"sessionState": state,
            "messages": [{"contentType": "PlainText", "content": source + " for " + guests}]}
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignore_missing(call, *codes):
    """Cleanup wrapper: the given not-found codes mean already gone, anything else raises."""

    def undo():
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return undo


def _await(ctx, probe, accept, what, cap_s=300.0):
    """Read probe() until it lands in accept; fail on a Failed status or the deadline."""
    end = time.monotonic() + max(30.0, min(cap_s, _time_left(ctx) - 60.0))
    last = None
    while True:
        last = probe()
        if last in accept:
            return last
        assert last != "Failed", f"{what} went to {last!r}"
        if time.monotonic() > end:
            raise AssertionError(f"{what} stayed {last!r}; expected one of {sorted(accept)!r}")
        time.sleep(2)


def _service_role(ctx, principal, purpose):
    """Create a tagged role only the given service may assume, with no permissions."""
    iam = ctx.client("iam")
    role = ctx.unique_name(f"sim2real-xsvc-{purpose}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _until_role_usable(ctx, create, what):
    """Retry a create that names a just-made role until IAM has propagated it."""
    pause, err = 1.0, None
    for _ in range(9):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            err = exc.response["Error"]["Message"]
        if _time_left(ctx) < 90:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what} kept refusing the new role: {err!r}")


def _make_function(ctx):
    """The code hook: a function with no permissions, so it writes no log group."""
    fn = ctx.client("lambda")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", FUNCTION_CODE)
    name = ctx.unique_name("sim2real-xsvc-hook-")
    arn = _until_role_usable(ctx, lambda: fn.create_function(
        FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role_arn,
        Code={"ZipFile": archive.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_ignore_missing(lambda n=name: fn.delete_function(FunctionName=n),
                                   "ResourceNotFoundException"))
    fn.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(lex, bot_id):
    """Delete the bot with its versions and aliases and wait until DescribeBot is not-found."""
    for _ in range(60):
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        # A bot still creating or versioning refuses DeleteBot.
        if status not in ("Creating", "Versioning"):
            break
        time.sleep(2)
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(40):
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described 80 s after DeleteBot")


def _version_status(lex, bot_id, version):
    """The version's status; a version not yet readable reports as Versioning."""
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "Versioning"


def _published_bot(ctx, fn_name, fn_arn):
    """Build a bot whose intent runs both code hooks, publish version 1 under a new alias."""
    lex = ctx.client("lexv2-models")
    fn = ctx.client("lambda")
    role_arn = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    bot_name = ctx.unique_name("sim2real-xsvc-bot-")
    bot_id = _until_role_usable(ctx, lambda: lex.create_bot(
        botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lex, b))
    _await(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": LOCALE}
    lex.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.5)
    _await(ctx, lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"], {"NotBuilt"},
           "locale")
    intent_cfg = {"intentName": INTENT,
                  "sampleUtterances": [{"utterance": u} for u in UTTERANCES],
                  "dialogCodeHook": {"enabled": True},
                  "fulfillmentCodeHook": {"enabled": True}}
    intent_id = lex.create_intent(**draft, **intent_cfg)["intentId"]
    prompt = {"messageGroups": [{"message": {"plainTextMessage": {"value": "For how many?"}}}],
              "maxRetries": 1, "allowInterrupt": True}
    slot_id = lex.create_slot(**draft, intentId=intent_id, slotName=SLOT,
                              slotTypeId="AMAZON.Number",
                              valueElicitationSetting={"slotConstraint": "Required",
                                                       "promptSpecification": prompt})["slotId"]
    lex.update_intent(**draft, intentId=intent_id, **intent_cfg,
                      slotPriorities=[{"priority": 1, "slotId": slot_id}])
    lex.build_bot_locale(**draft)
    _await(ctx, lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"], {"Built"},
           "locale build", cap_s=420)
    version = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={LOCALE: {"sourceBotVersion": "DRAFT"}}
    )["botVersion"]
    _await(ctx, lambda: _version_status(lex, bot_id, version), {"Available"}, "bot version")
    alias_id = lex.create_bot_alias(
        botId=bot_id, botAliasName="live", botVersion=version,
        botAliasLocaleSettings={LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
        tags={"sim2real": CHECK})["botAliasId"]
    _await(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], {"Available"}, "alias")
    # Only this alias of this bot may invoke the hook.
    fn.add_permission(
        FunctionName=fn_name, StatementId="lex-live-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": LOCALE}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lex calls the hook as DialogCodeHook on each user input and FulfillmentCodeHook once slots fill.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    runtime = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _make_function(ctx)
    target = _published_bot(ctx, fn_name, fn_arn)
    session = ctx.unique_name("s")

    first = runtime.recognize_text(**target, sessionId=session, text="reserve a table")
    state = first["sessionState"]
    assert state.get("sessionAttributes", {}).get("trail") == "DialogCodeHook", (
        f"after the opening input the hook trail is {state.get('sessionAttributes')!r}, "
        f"expected one DialogCodeHook call"
    )
    assert state["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": SLOT}, (
        f"after the hook delegated Lex chose {state['dialogAction']!r}, expected ElicitSlot {SLOT}"
    )
    assert (state["intent"]["name"], state["intent"]["state"]) == (INTENT, "InProgress"), (
        f"the opening turn left intent {state['intent']!r}, expected {INTENT} InProgress"
    )

    second = runtime.recognize_text(**target, sessionId=session, text="4")
    state = second["sessionState"]
    assert state["sessionAttributes"]["trail"] == (
        "DialogCodeHook,DialogCodeHook,FulfillmentCodeHook"), (
        f"after the slot answer the trail is {state['sessionAttributes']['trail']!r}, expected "
        f"a second DialogCodeHook then one FulfillmentCodeHook"
    )
    assert [m["content"] for m in second["messages"]] == ["FulfillmentCodeHook for 4"], (
        f"the closing turn returned {second['messages']!r}, expected the fulfillment hook's reply"
    )
    assert (state["intent"]["name"], state["intent"]["state"]) == (INTENT, "Fulfilled"), (
        f"the closing turn left intent {state['intent']!r}, expected {INTENT} Fulfilled"
    )
    stored = runtime.get_session(**target, sessionId=session)["sessionState"]
    assert stored["sessionAttributes"] == state["sessionAttributes"], (
        f"GetSession reads {stored.get('sessionAttributes')!r}, expected the last turn's "
        f"{state['sessionAttributes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
