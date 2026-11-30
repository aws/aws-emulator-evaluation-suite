"""code-hook-receives-an-obfuscated-slot-value-in-clear-while-text-logs-mask-it."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-receives-an-obfuscated-slot-value-in-clear-while-text-logs-mask-it"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "CheckVoucher"
_SLOT = "VoucherCode"
_OPENER = "check my voucher"
_UTTERANCES = ["check my voucher", "look up a voucher", "is my voucher valid"]

# The fulfillment function answers with the slot value exactly as its event carried it.
_HANDLER = '''
import json

def handler(event, context):
    intent = event["sessionState"]["intent"]
    slot = (intent.get("slots") or {}).get("VoucherCode") or {}
    value = slot.get("value") or {}
    heard = {"original": value.get("originalValue"),
             "interpreted": value.get("interpretedValue")}
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "slots": intent.get("slots"),
                       "state": "Fulfilled"},
        },
        "messages": [{"contentType": "PlainText", "content": json.dumps(heard, sort_keys=True)}],
    }
'''


def _budget(ctx, cap_s: float) -> float:
    """A wait bounded by what is left of the check's own budget, never below a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 60.0))


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, budget_s=60.0):
    """Delete a log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _until(ctx, read, done, what, cap_s=240.0):
    """Poll read() until done(value); a Failed status or the deadline raises with the value."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = None
    while time.monotonic() < deadline:
        value = read()
        if done(value):
            return value
        assert value != "Failed", f"{what} went to Failed"
        time.sleep(2)
    raise AssertionError(f"{what} was still {value!r} when the wait ran out")


def _assumable(ctx, create, what):
    """Run create() until a newly made role is accepted, backing off for at most 10 tries."""
    pause = 1.0
    message = None
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] not in ("InvalidParameterValueException", "ValidationException"):
                raise
            message = err["Message"]
        left = ctx.time_left()
        if left is not None and left < 120:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was not accepted: {message!r}")


def _make_role(ctx, principal, label, inline=None):
    """A role only the named service principal may assume, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="conversation-logs",
                            PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="conversation-logs"),
            "NoSuchEntity"))
    return arn


def _make_function(ctx):
    """The fulfillment function, packaged from the handler source above."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _make_role(ctx, "lambda.amazonaws.com", "voucher-fn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-voucher-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", f"function {name}")
    return name, arn


def _drop_bot(lm, bot_id, budget_s=60.0):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"the bot was still listed {budget_s}s after DeleteBot")


def _test_alias(lm, bot_id):
    """The bot's built-in test alias, which serves the DRAFT version."""
    token = None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        for summary in page["botAliasSummaries"]:
            if summary.get("botAliasName") == "TestBotAlias":
                return summary["botAliasId"]
        token = page.get("nextToken")
        if not token:
            raise AssertionError("the new bot lists no TestBotAlias")


def _session_log(logs, group, session):
    """Every conversation-log record in the group that names this session."""
    records, token = [], None
    while True:
        page = logs.filter_log_events(logGroupName=group, filterPattern=f'"{session}"',
                                      **({"nextToken": token} if token else {}))
        records += [json.loads(e["message"]) for e in page.get("events", [])]
        token = page.get("nextToken")
        if not token:
            return records


def _paths_holding(node, needle, path=""):
    """The JSON paths, list indexes elided, of every string under node that contains needle."""
    if isinstance(node, dict):
        return [p for k, v in node.items() for p in _paths_holding(v, needle, f"{path}.{k}")]
    if isinstance(node, list):
        return [p for v in node for p in _paths_holding(v, needle, f"{path}[]")]
    return [path] if isinstance(node, str) and needle in node else []


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A slot marked for obfuscation reaches the fulfillment hook and the caller in clear, while
    the conversation text log records the turn that supplied it as the slot's name in braces.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/monitoring-obfuscate.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real-xsvc/lex-text-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    writes = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"{group_arn}:*"}]}
    bot_role = _make_role(ctx, "lexv2.amazonaws.com", "voucher-bot", inline=writes)
    fn_name, fn_arn = _make_function(ctx)

    bot_name = ctx.unique_name("sim2real-xsvc-voucher-bot-")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], f"bot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot")

    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "locale")
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(intentName=_INTENT, **where, sampleUtterances=utterances,
                                 fulfillmentCodeHook={"enabled": True})["intentId"]
    slot_id = lm.create_slot(
        slotName=_SLOT, slotTypeId="AMAZON.AlphaNumeric", intentId=intent_id, **where,
        obfuscationSetting={"obfuscationSettingType": "DefaultObfuscation"},
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "maxRetries": 1,
                "messageGroups": [{"message": {"plainTextMessage": {
                    "value": "What is the voucher code?"}}}]}})["slotId"]
    lm.update_intent(intentId=intent_id, intentName=_INTENT, **where,
                     sampleUtterances=utterances, fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}])
    lm.build_bot_locale(**where)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "Built", "locale build", cap_s=420.0)

    alias_id = _test_alias(lm, bot_id)
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
        conversationLogSettings={"textLogSettings": [{"enabled": True, "destination": {
            "cloudWatch": {"cloudWatchLogGroupArn": group_arn, "logPrefix": "turns"}}}]})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], lambda s: s == "Available", "alias")

    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("voucher-")
    code = "vc" + uuid.uuid4().hex[:6]
    opener = lr.recognize_text(**target, sessionId=session, text=_OPENER)
    action = opener["sessionState"]["dialogAction"]
    assert (action.get("type"), action.get("slotToElicit")) == ("ElicitSlot", _SLOT), (
        f"the opening turn answered dialog action {action!r}, expected ElicitSlot {_SLOT!r}")

    turn = lr.recognize_text(**target, sessionId=session, text=code)
    contents = [m.get("content") for m in turn.get("messages", [])]
    assert len(contents) == 1, f"the fulfilled turn returned messages {contents!r}, expected one"
    heard = json.loads(contents[0])
    assert heard["original"] == code, (
        f"the hook's event carried original value {heard['original']!r}, expected the "
        f"unobfuscated {code!r}")
    assert (heard["interpreted"] or "").lower() == code, (
        f"the hook's event carried interpreted value {heard['interpreted']!r}, expected {code!r}")
    answered = turn["sessionState"]["intent"]
    assert answered["state"] == "Fulfilled", (
        f"the second turn left the intent {answered.get('state')!r}, expected Fulfilled")
    assert answered["slots"][_SLOT]["value"]["originalValue"] == code, (
        f"RecognizeText returned slot {answered['slots'][_SLOT]!r}, expected the clear {code!r}")

    masked = "{" + _SLOT + "}"
    records = _until(
        ctx, lambda: _session_log(logs, group, session),
        lambda rs: any(r.get("inputTranscript") == masked for r in rs),
        "the conversation text log", cap_s=180.0)
    transcripts = sorted(r.get("inputTranscript") for r in records)
    assert masked in transcripts and _OPENER in transcripts, (
        f"the text log holds transcripts {transcripts!r} for the session, expected "
        f"{_OPENER!r} and {masked!r}")
    leaked = sorted({path for r in records for path in _paths_holding(r, code)})
    # A slot value the bot's own reply repeats is not obfuscated; every other field masks it.
    assert leaked == [".messages[].content"], (
        f"text-log fields {leaked!r} carry the slot's value in clear, expected only the reply "
        f"text the hook wrote")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
