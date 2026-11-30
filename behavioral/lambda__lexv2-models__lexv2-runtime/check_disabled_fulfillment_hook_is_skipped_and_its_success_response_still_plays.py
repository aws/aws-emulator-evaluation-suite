"""disabled-fulfillment-hook-is-skipped-and-its-success-response-still-plays."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-fulfillment-hook-is-skipped-and-its-success-response-still-plays"
GROUP = "code-hook-switch"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_ON = ("RenewMembership", ["renew my gym membership", "extend my membership"])
_OFF = ("PauseMembership", ["pause my gym membership", "freeze my membership"])
_DONE = "your membership is updated"

# Every run of the fulfillment hook stamps the intent it fulfilled and a counter it keeps in the
# session, so a turn the hook never saw carries neither.
_FUNCTION_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["fulfilledBy"] = state["intent"]["name"]
    attrs["hookRuns"] = str(int(attrs.get("hookRuns", "0")) + 1)
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText", "content": "handled by the hook"}],
    }
'''


def _teardown(undo, *gone_codes):
    """Run undo(); only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 45.0))


def _until(ctx, read, ok, what, cap=240.0):
    """Poll read() until ok(value) holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _assumable(ctx, make, what):
    """Retry make() while IAM has not yet made a new role assumable; at most 10 attempts."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return make()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was never accepted: {last!r}")


def _service_role(ctx, principal, prefix):
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx, lam):
    """The fulfillment function. Its role grants nothing, so it never writes a log group."""
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-gymhook-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("fulfil.py", _FUNCTION_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-gymhook-")
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="fulfil.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s != "Pending", "the function to leave Pending")
    return name, arn


def _remove_bot(lm, bot_id):
    """Delete the bot and wait until it is gone, so the role it uses outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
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
    raise AssertionError("the bot was still listed 45 s after DeleteBot")


def _build(ctx, lm, bot_id):
    def status():
        return lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                      localeId=_LOCALE)["botLocaleStatus"]

    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(ctx, status, lambda s: s in ("Built", "Failed"), "the locale build", cap=420.0)
    assert built == "Built", f"the locale build ended {built!r}, expected 'Built'"


def _bot(ctx, lm, lam, fn_name, fn_arn):
    """A bot with one intent whose fulfillment hook is enabled and one whose hook is disabled."""
    role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-gymbot-")
    bot_name = ctx.unique_name("sim2real-xsvc-gymbot-")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot to become Available")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                               localeId=_LOCALE)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "the locale to be created")
    ids = {}
    for (name, phrases), enabled in ((_ON, True), (_OFF, False)):
        ids[name] = lm.create_intent(
            botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=name,
            sampleUtterances=[{"utterance": p} for p in phrases],
            fulfillmentCodeHook=_hook_settings(enabled))["intentId"]
    _build(ctx, lm, bot_id)

    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"a new bot listed {len(aliases)} aliases, expected its draft alias"
    alias_id, alias_name = aliases[0]["botAliasId"], aliases[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "the alias to become Available")
    return bot_id, alias_id, ids[_OFF[0]]


def _hook_settings(enabled):
    """Fulfillment hook settings whose success path answers with _DONE."""
    done = {"messageGroups": [{"message": {"plainTextMessage": {"value": _DONE}}}],
            "allowInterrupt": True}
    return {"enabled": enabled, "active": True,
            "postFulfillmentStatusSpecification": {"successResponse": done}}


def _turn(lr, where, session, text):
    answer = lr.recognize_text(**where, sessionId=session, text=text)
    state = answer["sessionState"]
    return (state["intent"]["name"], state["intent"]["state"],
            state.get("sessionAttributes") or {},
            [m.get("content") for m in answer.get("messages", [])])


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A disabled fulfillment hook is never run: Lex answers with the success response as if it
    had succeeded, an enabled twin on the alias runs it, and enabling it makes the turn run it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lam = ctx.client("lambda")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx, lam)
    bot_id, alias_id, off_id = _bot(ctx, lm, lam, fn_name, fn_arn)
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("s")

    on = _turn(lr, where, session, _ON[1][0])
    assert on[:2] == (_ON[0], "Fulfilled"), f"the enabled intent's turn ended {on[:2]!r}"
    assert (on[2].get("fulfilledBy"), on[2].get("hookRuns")) == (_ON[0], "1"), (
        f"after the enabled intent the session attributes are {on[2]!r}; expected the hook's "
        f"fulfilledBy={_ON[0]!r} and hookRuns='1'"
    )
    assert on[3] == ["handled by the hook"], f"the enabled intent returned messages {on[3]!r}"

    off = _turn(lr, where, session, _OFF[1][0])
    assert off[:2] == (_OFF[0], "ReadyForFulfillment"), (
        f"the disabled intent's turn ended {off[:2]!r}, expected {_OFF[0]!r} ReadyForFulfillment"
    )
    assert off[3] == [_DONE], (
        f"the disabled intent returned messages {off[3]!r}, expected only its success response "
        f"{_DONE!r}, as if the hook had returned successfully"
    )
    assert (off[2].get("fulfilledBy"), off[2].get("hookRuns")) == (_ON[0], "1"), (
        f"after the disabled intent the session attributes are {off[2]!r}; the hook must not "
        f"have run again, so they stay fulfilledBy={_ON[0]!r}, hookRuns='1'"
    )
    assert "handled by the hook" not in off[3], (
        f"the disabled intent returned the hook's message: {off[3]!r}"
    )
    stored = lr.get_session(**where, sessionId=session)["sessionState"]
    assert stored.get("sessionAttributes", {}).get("hookRuns") == "1", (
        f"GetSession reads attributes {stored.get('sessionAttributes')!r}, expected hookRuns='1'"
    )

    lm.update_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentId=off_id, intentName=_OFF[0],
        sampleUtterances=[{"utterance": p} for p in _OFF[1]],
        fulfillmentCodeHook=_hook_settings(True))
    _build(ctx, lm, bot_id)
    again = _turn(lr, where, session, _OFF[1][0])
    assert again[:2] == (_OFF[0], "Fulfilled"), f"the re-enabled intent's turn ended {again[:2]!r}"
    assert (again[2].get("fulfilledBy"), again[2].get("hookRuns")) == (_OFF[0], "2"), (
        f"once its hook is enabled the intent's turn left attributes {again[2]!r}; expected "
        f"fulfilledBy={_OFF[0]!r} and hookRuns='2'"
    )
    assert again[3] == ["handled by the hook"], f"the re-enabled intent returned {again[3]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
