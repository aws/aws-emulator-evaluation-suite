"""code-hook-event-carries-sentiment-only-when-the-alias-detects-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-carries-sentiment-only-when-the-alias-detects-it"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "CheckBalance"
_UTTERANCES = ["check my balance", "what is my balance", "how much money do i have"]
_TEXT = "check my balance, this service is wonderful and i love it"
_SENTIMENTS = {"MIXED", "NEGATIVE", "NEUTRAL", "POSITIVE"}

# The hook records, per interpretation in its event, the sentiment label it carried (null when
# the interpretation has no sentimentResponse), then fulfils the intent.
_HOOK = r'''
import json


def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    labels = {}
    for item in event.get("interpretations") or []:
        found = item.get("sentimentResponse")
        labels[item["intent"]["name"]] = found["sentiment"] if found else None
    attrs["labels"] = json.dumps(labels, sort_keys=True)
    intent = dict(state.get("intent") or {})
    if event.get("invocationSource") == "FulfillmentCodeHook":
        intent["state"] = "Fulfilled"
        action = {"type": "Close"}
    else:
        action = {"type": "Delegate"}
    return {"sessionState": {"sessionAttributes": attrs, "intent": intent,
                             "dialogAction": action}}
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """Run undo(); a code in gone_codes means already deleted, anything else raises."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _status_poll(read, done, label, ctx, cap_s=300.0):
    """Read a status until it is in done, within the time the check has left."""
    budget = max(30.0, min(cap_s, _time_left(ctx) - 60.0))
    deadline = time.monotonic() + budget
    last = None
    while time.monotonic() < deadline:
        last = read()
        if last in done:
            return last
        assert last != "Failed", f"{label} reached Failed"
        time.sleep(2)
    raise AssertionError(
        f"{label} was {last!r} after {budget:.0f}s, expected one of {sorted(done)}")


def _first_use_of_role(ctx, make):
    """Retry make() while a just-created role is not assumable yet, backing off."""
    pause, why = 1.0, None
    for _ in range(10):
        try:
            return make()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            why = exc.response["Error"]["Message"]
        if _time_left(ctx) < 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"a new role was still refused: {why!r}")


def _service_role(ctx, principal, actions=()):
    """A role only the given service principal may assume, allowed only the given actions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-mood-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if actions:
        grant = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": list(actions), "Resource": "*"}]}
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"),
            "NoSuchEntity"))
    return arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot once it is idle and wait until it is gone, before its role goes."""
    _status_poll(lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available", "Inactive"},
                 "bot before deletion", ctx, cap_s=120)
    lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still existed 60s after DeleteBot")


def _version_status(lm, bot, version):
    """The version's status, or "Absent" while a just-created version is not readable yet."""
    try:
        return lm.describe_bot_version(botId=bot, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "Absent"
        raise


def _two_aliases(ctx):
    """A published bot version behind two hooked aliases, only one of which detects sentiment."""
    lam, lm = ctx.client("lambda"), ctx.client("lexv2-models")
    fn_role = _service_role(ctx, "lambda.amazonaws.com")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", ("comprehend:DetectSentiment",))
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    fn = ctx.unique_name("sim2real-xsvc-mood-fn-")
    fn_arn = _first_use_of_role(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="hook.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"])
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot = _first_use_of_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-mood-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"])
    ctx.on_cleanup(lambda b=bot: _remove_bot(ctx, lm, b))
    _status_poll(lambda: lm.describe_bot(botId=bot)["botStatus"], {"Available"}, "bot", ctx)
    draft = {"botId": bot, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _status_poll(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], {"NotBuilt"},
                 "locale", ctx)
    lm.create_intent(**draft, intentName=_INTENT,
                     sampleUtterances=[{"utterance": u} for u in _UTTERANCES],
                     dialogCodeHook={"enabled": True}, fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(**draft)
    _status_poll(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], {"Built"},
                 "locale build", ctx)
    version = lm.create_bot_version(botId=bot, botVersionLocaleSpecification={
        _LOCALE: {"sourceBotVersion": "DRAFT"}})["botVersion"]
    _status_poll(lambda: _version_status(lm, bot, version), {"Available"}, "version", ctx)

    hook = {_LOCALE: {"enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
        "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}}
    targets = {}
    for label, detect in (("detecting", True), ("plain", False)):
        alias_id = lm.create_bot_alias(
            botId=bot, botAliasName=ctx.unique_name(f"{label}-"), botVersion=version,
            botAliasLocaleSettings=hook, sentimentAnalysisSettings={"detectSentiment": detect},
            tags={"sim2real": CHECK})["botAliasId"]
        _status_poll(lambda a=alias_id: lm.describe_bot_alias(botId=bot, botAliasId=a)
                     ["botAliasStatus"], {"Available"}, f"{label} alias", ctx)
        lam.add_permission(
            FunctionName=fn, StatementId=f"lex-{label}", Action="lambda:InvokeFunction",
            Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
            SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot}/{alias_id}")
        targets[label] = {"botId": bot, "botAliasId": alias_id, "localeId": _LOCALE}
    return targets


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Through an alias that detects sentiment, each interpretation in the hook's event carries
    the sentimentResponse Lex returns to the caller; through one that does not, none does.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lr = ctx.client("lexv2-runtime")
    targets = _two_aliases(ctx)

    answer = lr.recognize_text(**targets["detecting"], sessionId=ctx.unique_name("sim2real-s-"),
                               text=_TEXT)
    told = {i["intent"]["name"]: i.get("sentimentResponse", {}).get("sentiment")
            for i in answer["interpretations"]}
    heard = json.loads(answer["sessionState"]["sessionAttributes"]["labels"])
    assert answer["sessionState"]["intent"]["name"] == _INTENT, (
        f"the utterance was read as {answer['sessionState']['intent']['name']!r}"
    )
    assert set(told.values()) <= _SENTIMENTS and _INTENT in told, (
        f"the detecting alias returned interpretation sentiments {told!r}, expected a label "
        f"from {sorted(_SENTIMENTS)} on each"
    )
    assert heard == told, (
        f"the hook event's interpretations carried sentiments {heard!r}, expected the "
        f"{told!r} Lex returned to the caller"
    )
    assert answer["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"the detecting alias left the intent {answer['sessionState']['intent']['state']!r}"
    )

    quiet = lr.recognize_text(**targets["plain"], sessionId=ctx.unique_name("sim2real-s-"),
                              text=_TEXT)
    none_told = [i for i in quiet["interpretations"] if "sentimentResponse" in i]
    assert none_told == [], (
        f"an alias without sentiment detection returned sentiment on {len(none_told)} "
        f"interpretation(s)"
    )
    unheard = json.loads(quiet["sessionState"]["sessionAttributes"]["labels"])
    assert unheard == {name: None for name in told}, (
        f"through the alias without detection the hook event carried {unheard!r}, expected the "
        f"same interpretations with no sentimentResponse"
    )
    assert quiet["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"the plain alias left the intent {quiet['sessionState']['intent']['state']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
