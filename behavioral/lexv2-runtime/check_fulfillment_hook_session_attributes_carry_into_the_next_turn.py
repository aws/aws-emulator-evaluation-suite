"""fulfillment-hook-session-attributes-carry-into-the-next-turn."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-session-attributes-carry-into-the-next-turn"
GROUP = "code-hook"
SERVICES = ["lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "RenewBook"
_PHRASES = ["renew my library book", "extend my book loan", "renew a book"]
_TEXT = "renew my library book"

# Fulfillment hook: counts the turns it has fulfilled in a session attribute, records the exact
# transcript it was given, and answers with the reversed request attribute it received.
_HOOK_SOURCE = '''
def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["turns"] = str(int(attrs.get("turns", "0")) + 1)
    attrs["heard"] = event.get("inputTranscript", "")
    marker = (event.get("requestAttributes") or {}).get("marker", "")
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "requestAttributes": {"answered": marker[::-1]},
        "messages": [{"contentType": "PlainText", "content": "turn " + attrs["turns"]}],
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Session attributes a fulfillment hook returns are stored and handed to the next turn's hook.

    The hook's own request attributes reach the caller, and GetSession reads its last write.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    bot_id, alias_id = _bot_with_hook(ctx)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("sim2real-sess-")
    seed = ctx.unique_name("k")

    first = lr.recognize_text(**target, sessionId=session, text=_TEXT,
                              sessionState={"sessionAttributes": {"seed": seed}},
                              requestAttributes={"marker": seed})
    assert first["sessionState"]["sessionAttributes"] == {
        "seed": seed, "turns": "1", "heard": _TEXT}, (
        f"after one fulfilled turn the attributes are {first['sessionState']['sessionAttributes']!r}"
        f", expected the caller's seed plus the hook's turns=1 and heard={_TEXT!r}"
    )
    assert first["requestAttributes"] == {"answered": seed[::-1]}, (
        f"the turn returned request attributes {first.get('requestAttributes')!r}, expected the "
        f"hook's answer {{'answered': {seed[::-1]!r}}}"
    )
    assert [m["content"] for m in first["messages"]] == ["turn 1"], (
        f"the first turn returned {first['messages']!r}, expected the hook's 'turn 1'"
    )

    # The second turn sends no session state: the hook can only count from what Lex stored.
    second = lr.recognize_text(**target, sessionId=session, text="extend my book loan")
    assert [m["content"] for m in second["messages"]] == ["turn 2"], (
        f"the second turn returned {second['messages']!r}, expected 'turn 2' from the stored count"
    )
    assert second["sessionState"]["sessionAttributes"] == {
        "seed": seed, "turns": "2", "heard": "extend my book loan"}, (
        f"after two turns the attributes are {second['sessionState']['sessionAttributes']!r}"
    )
    assert second.get("requestAttributes", {}) == {"answered": ""}, (
        f"a turn sent without request attributes returned {second.get('requestAttributes')!r}, "
        f"expected the hook's empty answer only"
    )
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert stored["sessionAttributes"] == second["sessionState"]["sessionAttributes"], (
        f"GetSession reads attributes {stored['sessionAttributes']!r}, expected the second turn's "
        f"{second['sessionState']['sessionAttributes']!r}"
    )
    assert (stored["intent"]["name"], stored["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"GetSession reads intent {stored.get('intent')!r}, expected {_INTENT!r} Fulfilled"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
