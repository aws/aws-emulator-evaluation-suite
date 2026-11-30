"""dialog-code-hook-failed-intent-gets-the-failure-response."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-code-hook-failed-intent-gets-the-failure-response"
GROUP = "code-hooks"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "CheckBalance"
_SAMPLES = ("check my balance", "what is my balance", "show my account balance")
_ON_SUCCESS = "Your balance lookup went through."
_ON_FAILURE = "We could not look up your balance."

# The function marks the intent Failed only when the request attribute asks it to.
_HANDLER = '''
def handler(event, context):
    intent = dict(event["sessionState"]["intent"])
    verdict = (event.get("requestAttributes") or {}).get("verdict")
    intent["state"] = "Failed" if verdict == "fail" else "InProgress"
    return {"sessionState": {"dialogAction": {"type": "Delegate"}, "intent": intent}}
'''


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _window(ctx, cap_s):
    """Seconds a wait may use: at most ``cap_s``, never past the check's own budget."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _settle(ctx, read, wanted, label, cap_s=180.0):
    """Poll ``read()`` until it returns a member of ``wanted``; raise on a Failed status."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    seen = None
    while True:
        seen = read()
        if seen in wanted:
            return seen
        assert seen != "Failed", f"{label} went to Failed"
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} stayed {seen!r}; wanted one of {sorted(wanted)}")
        time.sleep(2)


def _until_role_usable(ctx, create, label):
    """Retry ``create`` while a just-made role is not assumable yet (at most 10 attempts)."""
    deadline = time.monotonic() + _window(ctx, 90.0)
    delay, last = 1.0, None
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{label}: the role was never accepted: {last!r}")


def _service_role(ctx, principal, label):
    """A role only ``principal`` may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _hook_function(ctx):
    """The code-hook function; it may write no logs, so it leaves no log group."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    arn = _until_role_usable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": blob.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(lm, bot_id):
    """Delete the bot and wait for it to be gone before its role goes."""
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
    raise AssertionError(f"bot {bot_id} still listed 50s after DeleteBot")


def _say(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "allowInterrupt": False}


def _wired_bot(ctx, fn_name, fn_arn):
    """A built bot whose intent runs the function on its initial response; returns (bot, alias)."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "lexbot")
    bot_id = _until_role_usable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _settle(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _settle(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"NotBuilt"}, "locale")
    lm.create_intent(
        intentName=_INTENT, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        sampleUtterances=[{"utterance": u} for u in _SAMPLES],
        dialogCodeHook={"enabled": True},
        initialResponseSetting={"codeHook": {
            "active": True, "enableCodeHookInvocation": True,
            "postCodeHookSpecification": {"successResponse": _say(_ON_SUCCESS),
                                          "failureResponse": _say(_ON_FAILURE)}}})
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _settle(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"Built"}, "locale build", cap_s=420.0)
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"expected the one DRAFT test alias, found {len(drafts)}"
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=drafts[0]["botAliasId"])
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/"
                  f"{alias['botAliasId']}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"], botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: lm.describe_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"])["botAliasStatus"], {"Available"}, "alias")
    return bot_id, alias["botAliasId"]


def _until_lex_can_invoke(ctx, lr, where, text, **extra):
    """Send a warm-up turn in its own session until the new invoke permission has taken effect."""
    deadline = time.monotonic() + _window(ctx, 90.0)
    delay, last = 1.0, None
    for _ in range(10):
        try:
            lr.recognize_text(**where, sessionId=ctx.unique_name("sim2real-warm-"), text=text,
                              **extra)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "DependencyFailedException" or "Access denied" not in err["Message"]:
                raise
            last = err["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"Lex never got to invoke the function: {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dialog code hook that returns intent.state Failed gets the hook's failure response.

    The same intent and function, returning a non-failed state, gets the success response.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/paths-code-hook.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id, alias_id = _wired_bot(ctx, fn_name, fn_arn)
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    _until_lex_can_invoke(ctx, lr, where, "show my account balance",
                          requestAttributes={"verdict": "pass"})

    # Control: the hook succeeds, so its success response is what the user hears.
    fine = ctx.unique_name("sim2real-sess-")
    ok = lr.recognize_text(**where, sessionId=fine, text="check my balance",
                           requestAttributes={"verdict": "pass"})
    said = [m.get("content") for m in ok.get("messages", [])]
    assert _ON_SUCCESS in said and _ON_FAILURE not in said, (
        f"a succeeding hook produced messages {said!r}; expected the success response "
        f"{_ON_SUCCESS!r} and not the failure response"
    )
    assert ok["sessionState"]["intent"]["state"] != "Failed", (
        f"the succeeding hook left the intent {ok['sessionState']['intent']['state']!r}"
    )

    broken = ctx.unique_name("sim2real-sess-")
    bad = lr.recognize_text(**where, sessionId=broken, text="check my balance",
                            requestAttributes={"verdict": "fail"})
    said = [m.get("content") for m in bad.get("messages", [])]
    assert _ON_FAILURE in said and _ON_SUCCESS not in said, (
        f"a hook returning intent.state Failed produced messages {said!r}; expected the failure "
        f"response {_ON_FAILURE!r} and not the success response"
    )
    assert bad["sessionState"]["intent"]["name"] == _INTENT, (
        f"the failed turn names intent {bad['sessionState']['intent']['name']!r}"
    )
    stored = lr.get_session(**where, sessionId=broken)
    assert stored["sessionState"]["intent"]["state"] == "Failed", (
        f"GetSession reports the failed turn's intent as "
        f"{stored['sessionState']['intent']['state']!r}, expected 'Failed'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
