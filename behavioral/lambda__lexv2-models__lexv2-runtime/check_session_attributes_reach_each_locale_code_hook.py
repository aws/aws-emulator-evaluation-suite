"""session-attributes-reach-each-locale-code-hook."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-attributes-reach-each-locale-code-hook"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

LOCALES = ("en_US", "en_GB")
INTENT = "TrackParcel"
UTTERANCES = ["track my parcel", "where is my package", "parcel status"]

# Both hooks of each locale's function copy the session attribute they were handed into a
# per-hook attribute and name the function that ran, so the caller sees what each received.
FUNCTION_CODE = '''
def handler(event, context):
    state = dict(event["sessionState"])
    attrs = dict(state.get("sessionAttributes") or {})
    key = "dialogSaw" if event["invocationSource"] == "DialogCodeHook" else "fulfilSaw"
    attrs[key] = attrs.get("member", "<none>") + "@" + context.function_name
    state["sessionAttributes"] = attrs
    if event["invocationSource"] == "DialogCodeHook":
        state["dialogAction"] = {"type": "Delegate"}
        return {"sessionState": state}
    state["intent"] = dict(state["intent"], state="Fulfilled")
    state["dialogAction"] = {"type": "Close"}
    return {"sessionState": state,
            "messages": [{"contentType": "PlainText", "content": "found " + attrs["member"]}]}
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


def _make_function(ctx, purpose="hook"):
    """The code hook: a function with no permissions, so it writes no log group."""
    fn = ctx.client("lambda")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", f"{purpose}fn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", FUNCTION_CODE)
    name = ctx.unique_name(f"sim2real-xsvc-{purpose}-")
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


def _published_bot(ctx, hooks, intents, threshold):
    """Build every locale with the given intents, publish version 1 and alias it to the hooks.

    hooks maps a locale to its function (name, ARN); each intent is a CreateIntent config.
    """
    lex = ctx.client("lexv2-models")
    fn = ctx.client("lambda")
    role_arn = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    bot_name = ctx.unique_name("sim2real-xsvc-bot-")
    bot_id = _until_role_usable(ctx, lambda: lex.create_bot(
        botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lex, b))
    _await(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    for locale in hooks:
        draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": locale}
        lex.create_bot_locale(**draft, nluIntentConfidenceThreshold=threshold)
        _await(ctx, lambda d=draft: lex.describe_bot_locale(**d)["botLocaleStatus"],
               {"NotBuilt"}, f"locale {locale}")
        for cfg in intents:
            lex.create_intent(**draft, **cfg)
        lex.build_bot_locale(**draft)
    for locale in hooks:
        draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": locale}
        _await(ctx, lambda d=draft: lex.describe_bot_locale(**d)["botLocaleStatus"], {"Built"},
               f"build of {locale}", cap_s=420)
    version = lex.create_bot_version(
        botId=bot_id,
        botVersionLocaleSpecification={loc: {"sourceBotVersion": "DRAFT"} for loc in hooks},
    )["botVersion"]
    _await(ctx, lambda: _version_status(lex, bot_id, version), {"Available"}, "bot version")
    alias_id = lex.create_bot_alias(
        botId=bot_id, botAliasName="live", botVersion=version,
        botAliasLocaleSettings={loc: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": arn, "codeHookInterfaceVersion": "1.0"}}}
            for loc, (_, arn) in hooks.items()},
        tags={"sim2real": CHECK})["botAliasId"]
    _await(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], {"Available"}, "alias")
    # Only this alias of this bot may invoke each hook.
    for name, _ in hooks.values():
        fn.add_permission(
            FunctionName=name, StatementId="lex-live-alias", Action="lambda:InvokeFunction",
            Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
            SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    return bot_id, alias_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Session attributes stored by PutSession reach the dialog and fulfillment hooks of each locale.

    Each locale's alias setting picks its own function, and each sees only its own session.
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/context-mgmt-session-attribs.html
    """
    runtime = ctx.client("lexv2-runtime")
    hooks = {loc: _make_function(ctx, f"hook{n}") for n, loc in enumerate(LOCALES)}
    intent = {"intentName": INTENT, "sampleUtterances": [{"utterance": u} for u in UTTERANCES],
              "dialogCodeHook": {"enabled": True}, "fulfillmentCodeHook": {"enabled": True}}
    bot_id, alias_id = _published_bot(ctx, hooks, [intent], 0.5)

    for locale, (fn_name, _) in hooks.items():
        target = {"botId": bot_id, "botAliasId": alias_id, "localeId": locale}
        session = ctx.unique_name("s")
        member = ctx.unique_name("m")
        runtime.put_session(**target, sessionId=session, sessionState={
            "sessionAttributes": {"member": member}, "dialogAction": {"type": "ElicitIntent"}},
            messages=[{"contentType": "PlainText", "content": "What can I track?"}])
        # The turn itself carries no session state: the hooks only see what Lex stored.
        reply = runtime.recognize_text(**target, sessionId=session, text="track my parcel")
        attrs = reply["sessionState"]["sessionAttributes"]
        seen = (attrs.get("dialogSaw"), attrs.get("fulfilSaw"))
        assert seen == (f"{member}@{fn_name}", f"{member}@{fn_name}"), (
            f"in {locale} the dialog/fulfillment hooks reported {seen!r}, expected both to see "
            f"the stored member through that locale's own function"
        )
        assert [m["content"] for m in reply["messages"]] == [f"found {member}"], (
            f"in {locale} the turn answered {reply['messages']!r}, expected the hook's reply"
        )
        intent_state = reply["sessionState"]["intent"]
        assert (intent_state["name"], intent_state["state"]) == (INTENT, "Fulfilled"), (
            f"in {locale} the turn left intent {intent_state!r}, expected {INTENT} Fulfilled"
        )
        stored = runtime.get_session(**target, sessionId=session)["sessionState"]
        assert stored["sessionAttributes"] == attrs, (
            f"in {locale} GetSession reads {stored.get('sessionAttributes')!r}, expected {attrs!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
