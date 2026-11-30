"""fulfillment-function-receives-nlu-confidence-for-every-interpretation."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-function-receives-nlu-confidence-for-every-interpretation"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_UTTERANCES = {
    "CheckBalance": ["what is my account balance", "show my balance", "how much money do i have"],
    "TransferFunds": ["transfer money to savings", "move funds between accounts",
                      "send money to my other account"],
}
_SAID = "what is my account balance"

# The function reports, per interpretation it was handed, the intent name, the member names and
# the nluConfidence value, then closes the intent as fulfilled.
_FUNCTION = '''
import json

def handler(event, context):
    seen = []
    for item in event.get("interpretations") or []:
        seen.append({"intent": item["intent"]["name"], "members": sorted(item),
                     "score": item.get("nluConfidence")})
    state = event["sessionState"]
    return {
        "sessionState": {
            "sessionAttributes": {"interpretations": json.dumps(seen),
                                  "source": event.get("invocationSource", "")},
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
        },
        "messages": [{"contentType": "PlainText", "content": "done"}],
    }
'''


def _teardown(undo, *not_found):
    """A cleanup running undo(); it returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, cap_s=300.0):
    """Poll read() until done(value); the wait never outlasts the check's own budget."""
    left = ctx.time_left()
    budget = min(cap_s, max(30.0, (left if left is not None else cap_s) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(2)


def _assumable(ctx, call, what):
    """Run call() while a just-created role is still propagating (bounded, backing off)."""
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        left = ctx.time_left()
        if left is not None and left < 90:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what} never accepted its new role: {last!r}")


def _service_role(ctx, principal, stem):
    """An IAM role only the given service principal may assume, with no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The code hook function; without log permissions it writes no log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "nlufn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION)
    name = ctx.unique_name("sim2real-xsvc-nlufn-")
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot, then wait until it is gone so the role it uses outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described after DeleteBot")


def _wired_bot(ctx):
    """A built bot whose two intents are fulfilled by the check's function through the test alias."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "nlubot")
    fn_name, fn_arn = _function(ctx)
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-nlubot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "bot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot status")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "new locale status")
    for intent, phrases in _UTTERANCES.items():
        lm.create_intent(**draft, intentName=intent,
                         sampleUtterances=[{"utterance": p} for p in phrases],
                         fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(**draft)
    _until(ctx, lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"],
           lambda s: s in ("Built", "Failed"), "locale build")
    status = lm.describe_bot_locale(**draft)["botLocaleStatus"]
    assert status == "Built", f"the locale build ended {status!r}, expected 'Built'"
    test_aliases = [a for a in lm.list_bot_aliases(botId=bot_id)["botAliasSummaries"]
                    if a["botVersion"] == "DRAFT"]
    assert len(test_aliases) == 1, f"the bot has {len(test_aliases)} DRAFT aliases, expected 1"
    alias_id, alias_name = test_aliases[0]["botAliasId"], test_aliases[0]["botAliasName"]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "alias status")
    return bot_id, alias_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The fulfillment function is handed every interpretation Lex ranked, alternatives included,
    each carrying the same NLU confidence score the caller's RecognizeText answer reports.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/using-intent-confidence-scores.html
    """
    lr = ctx.client("lexv2-runtime")
    bot_id, alias_id = _wired_bot(ctx)
    turn = lr.recognize_text(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                             sessionId=ctx.unique_name("s"), text=_SAID)

    state = turn["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"]) == ("CheckBalance", "Fulfilled"), (
        f"the turn ended on intent {state.get('intent')!r}, expected CheckBalance Fulfilled"
    )
    attrs = state.get("sessionAttributes") or {}
    assert attrs.get("source") == "FulfillmentCodeHook", (
        f"the function reported invocation source {attrs.get('source')!r}, expected "
        f"'FulfillmentCodeHook'"
    )
    handed = json.loads(attrs["interpretations"])
    answered = {i["intent"]["name"]: i.get("nluConfidence", {}).get("score")
                for i in turn["interpretations"]}
    seen = {i["intent"]: i["score"] for i in handed}
    assert set(seen) == set(answered), (
        f"the function was handed interpretations {sorted(seen)!r}, the caller got {sorted(answered)!r}"
    )
    assert {"CheckBalance", "TransferFunds"} <= set(seen), (
        f"the function was handed {sorted(seen)!r}, expected the matched intent and its alternative"
    )
    assert handed[0]["intent"] == "CheckBalance", (
        f"the first interpretation handed over was {handed[0]['intent']!r}, expected the matched "
        f"intent CheckBalance"
    )
    for name in ("CheckBalance", "TransferFunds"):
        entry = next(i for i in handed if i["intent"] == name)
        assert "nluConfidence" in entry["members"], (
            f"interpretation {name} was handed with members {entry['members']!r}, no nluConfidence"
        )
        assert isinstance(seen[name], (int, float)) and 0.0 <= seen[name] <= 1.0, (
            f"interpretation {name} carried nluConfidence {seen[name]!r}, expected a number in [0, 1]"
        )
        assert seen[name] == answered[name], (
            f"interpretation {name} carried nluConfidence {seen[name]!r} to the function but "
            f"{answered[name]!r} to the caller"
        )
    assert seen["CheckBalance"] > seen["TransferFunds"], (
        f"the matched intent scored {seen['CheckBalance']!r}, not above its alternative's "
        f"{seen['TransferFunds']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
