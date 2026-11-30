"""disabled-code-hook-invocation-takes-the-success-path-without-the-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-code-hook-invocation-takes-the-success-path-without-the-function"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_DONE = "That step is complete."
# Two intents differing only in enableCodeHookInvocation on their initial-response code hook.
_INTENTS = {
    "CheckBalance": (True, ["check my balance", "what is my account balance",
                            "show me my balance"]),
    "ResetPassword": (False, ["reset my password", "I forgot my password",
                              "change my password please"]),
}

# Records the invocation label it was called for, then delegates the next step back to Lex.
_FUNCTION_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["ran"] = event.get("invocationLabel", "")
    return {"sessionState": {
        "dialogAction": {"type": "Delegate"},
        "intent": {"name": state["intent"]["name"], "state": "InProgress"},
        "sessionAttributes": attrs}}
'''


def _undo(call, *gone_codes):
    """Run ``call`` at cleanup; only the resource's own not-found codes are swallowed."""

    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _deadline(ctx, cap_s):
    """A monotonic deadline of at most ``cap_s`` that never outlasts the check's own budget."""
    left = ctx.time_left()
    span = cap_s if left is None else max(20.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _await(ctx, read, wanted, what, cap_s=240):
    """Poll ``read()`` until it returns ``wanted``; a Failed state stops the wait at once."""
    until = _deadline(ctx, cap_s)
    while True:
        seen = read()
        if seen == wanted:
            return
        assert seen != "Failed", f"{what} became Failed while waiting for {wanted!r}"
        assert time.monotonic() < until, f"{what} is {seen!r}, still not {wanted!r}"
        time.sleep(2)


def _purge_log_group(ctx, logs, name):
    """Delete ``name`` until three reads in a row find it absent, within the cleanup budget."""
    until = _deadline(ctx, 120)
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name),
                  "ResourceNotFoundException")()
        else:
            clean += 1
            if clean == 3:
                return
        assert time.monotonic() < until, f"log group {name} kept reappearing"
        time.sleep(2)


def _service_role(ctx, principal, prefix):
    """A role only ``principal`` may assume, with no permissions; deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _while_role_settles(ctx, create, what):
    """Retry ``create`` while IAM has not yet made a new role assumable (bounded, backing off)."""
    until = _deadline(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidParameterValueException", "ValidationException"):
                raise
            reason = exc.response["Error"]["Message"]
        if time.monotonic() + pause > until:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what} kept refusing the new role: {reason!r}")


def _function(ctx):
    """The check's code hook function, active and ready to invoke."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-lexfn-")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    ctx.on_cleanup(lambda: _purge_log_group(ctx, logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("hook.py", _FUNCTION_SOURCE)
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot, then wait for it to be gone so its role is deleted after it."""
    _undo(lambda: lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
          "ResourceNotFoundException")()
    until = _deadline(ctx, 60)
    while True:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < until, f"bot {bot_id} still exists after DeleteBot"
        time.sleep(2)


def _outcome(path):
    """A dialog step that ends the conversation and marks which outcome Lex took."""
    return {"dialogAction": {"type": "EndConversation"}, "sessionAttributes": {"path": path}}


def _bot(ctx):
    """A built bot whose two intents each run an initial-response code hook, one disabled."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-lexbot-")
    fn_name, fn_arn = _function(ctx)
    bot_name = ctx.unique_name("sim2real-xsvc-acct-")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda: _remove_bot(ctx, lm, bot_id))
    _await(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], "Available", "bot")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _await(ctx, lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], "NotBuilt", "locale")
    done = {"messageGroups": [{"message": {"plainTextMessage": {"value": _DONE}}}],
            "allowInterrupt": True}
    for name, (invoke, phrases) in _INTENTS.items():
        lm.create_intent(
            **draft, intentName=name, sampleUtterances=[{"utterance": u} for u in phrases],
            dialogCodeHook={"enabled": True},
            initialResponseSetting={"codeHook": {
                "active": True, "enableCodeHookInvocation": invoke,
                "invocationLabel": f"{name}Start",
                "postCodeHookSpecification": {
                    "successResponse": done, "successNextStep": _outcome("success"),
                    "failureNextStep": _outcome("failure"),
                    "timeoutNextStep": _outcome("timeout")}}})
    lm.build_bot_locale(**draft)
    until = _deadline(ctx, 420)
    while True:
        locale = lm.describe_bot_locale(**draft)
        if locale["botLocaleStatus"] == "Built":
            break
        assert locale["botLocaleStatus"] != "Failed", (
            f"the locale build failed: {locale.get('failureReasons')!r}")
        assert time.monotonic() < until, f"the locale is {locale['botLocaleStatus']!r}, not Built"
        time.sleep(2)
    draft_aliases = []
    pages = {}
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **pages)
        draft_aliases += [a["botAliasId"] for a in page["botAliasSummaries"]
                          if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        pages = {"nextToken": page["nextToken"]}
    assert len(draft_aliases) == 1, f"the new bot has {len(draft_aliases)} DRAFT aliases, not 1"
    alias_id = draft_aliases[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    alias_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}"
    lam.add_permission(FunctionName=fn_name, StatementId="lex-draft-alias",
                       Action="lambda:InvokeFunction", Principal="lexv2.amazonaws.com",
                       SourceAccount=ctx.account, SourceArn=alias_arn)
    lm.update_bot_alias(botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
                        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {
                            "enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
                                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _await(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], "Available", "alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A code hook with enableCodeHookInvocation false is not run, yet Lex takes its success path.

    Its twin with the flag true runs the function, which then follows the same success path.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _bot(ctx)

    called = lr.recognize_text(**target, sessionId=ctx.unique_name("sim2real-on-"),
                               text="check my balance")
    state = called["sessionState"]
    assert state["intent"]["name"] == "CheckBalance", (
        f"the utterance resolved to {state['intent']['name']!r}, not CheckBalance"
    )
    assert state.get("sessionAttributes", {}).get("ran") == "CheckBalanceStart", (
        f"with invocation enabled the attributes are {state.get('sessionAttributes')!r}, "
        f"expected the function to record label 'CheckBalanceStart'"
    )
    assert state["sessionAttributes"].get("path") == "success", (
        f"after the function delegated the attributes are {state['sessionAttributes']!r}, "
        f"expected the success step's path=success"
    )
    assert [m["content"] for m in called["messages"]] == [_DONE], (
        f"the enabled hook's turn answered {called['messages']!r}, expected the success response"
    )

    skipped = lr.recognize_text(**target, sessionId=ctx.unique_name("sim2real-off-"),
                                text="reset my password")
    quiet = skipped["sessionState"]
    assert quiet["intent"]["name"] == "ResetPassword", (
        f"the utterance resolved to {quiet['intent']['name']!r}, not ResetPassword"
    )
    assert quiet.get("sessionAttributes", {}) == {"path": "success"}, (
        f"with invocation disabled the attributes are {quiet.get('sessionAttributes')!r}, "
        f"expected only the success step's path=success and no function mark"
    )
    assert [m["content"] for m in skipped["messages"]] == [_DONE], (
        f"the disabled hook's turn answered {skipped['messages']!r}, expected the success response"
    )
    assert (quiet["dialogAction"], quiet["intent"]["state"]) == (
        state["dialogAction"], state["intent"]["state"]), (
        f"the disabled hook ended at {quiet['dialogAction']!r} {quiet['intent']['state']!r}, "
        f"unlike the enabled twin's {state['dialogAction']!r} {state['intent']['state']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
