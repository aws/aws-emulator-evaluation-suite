"""disabled-elicitation-code-hook-is-not-invoked-on-slot-retry."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-elicitation-code-hook-is-not-invoked-on-slot-retry"
GROUP = "code-hooks"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_ON_LABEL = "CoffeeSizeMissed"
_OFF_LABEL = "TeaSizeMissed"
_HANDLER = """
import json

def handler(event, context):
    state = event["sessionState"]
    intent = state["intent"]
    slots = intent.get("slots") or {}
    size = (slots.get("CoffeeSize") or slots.get("TeaSize") or {}).get("value") or {}
    seen = {
        "label": event.get("invocationLabel"),
        "source": event.get("invocationSource"),
        "size": size.get("interpretedValue"),
    }
    print(json.dumps({"codeHookSeen": seen, "sessionId": event["sessionId"]}))
    attrs = dict(state.get("sessionAttributes") or {})
    calls = json.loads(attrs.get("codeHookCalls", "[]"))
    attrs["codeHookCalls"] = json.dumps(calls + [seen])
    return {"sessionState": {"dialogAction": {"type": "Delegate"}, "intent": intent,
                             "sessionAttributes": attrs}}
"""
_PENDING_BUILD = {"Creating", "Building", "Processing", "ReadyExpressTesting"}


def _gone(fn, *codes):
    """A teardown calling ``fn`` that treats only the named not-found codes as done."""

    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _budget(ctx, cap, floor=30.0):
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _until(ctx, read, ok, cap, what):
    """Read until ``ok(value)``; raise naming the last value when the bounded wait runs out."""
    end = time.monotonic() + _budget(ctx, cap)
    value = read()
    while not ok(value):
        if time.monotonic() > end:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _reap_logs(ctx, logs, group):
    """Delete the function's log group until three reads in a row find it absent."""
    end = time.monotonic() + _budget(ctx, 120.0, floor=20.0)
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {group} kept reappearing after deletion")
            time.sleep(2)


def _drop_bot(ctx, lex, bot_id):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    _gone(
        lambda: lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
        "ResourceNotFoundException",
    )()
    end = time.monotonic() + _budget(ctx, 180.0, floor=20.0)
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"bot {bot_id} still present after its deletion was requested")
        time.sleep(2)


def _function_role(ctx, iam, fn_name):
    """An execution role whose inline policy lets the function write only its own log group."""
    name = ctx.unique_name("sim2real-xsvc-hookfn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"Service": "lambda.amazonaws.com"},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [group_arn, f"{group_arn}:*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity")
    )
    return arn


def _bot_role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-hookbot-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"Service": "lexv2.amazonaws.com"},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _zip_handler():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, fn_name, role_arn):
    """CreateFunction, retried while the new execution role is not yet assumable."""
    end = time.monotonic() + _budget(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip_handler()},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if time.monotonic() > end:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(
        _gone(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )
    _until(
        ctx,
        lambda: lam.get_function_configuration(FunctionName=fn_name)["State"],
        lambda s: s != "Pending",
        120.0,
        "the function to leave Pending",
    )
    return arn


def _build_bot(ctx, lex, role_arn):
    """A bot with a coffee intent whose slot retry hook is enabled and a tea intent whose is not."""
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-teabot-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(ctx, lex, bot_id))
    status = _until(
        ctx,
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        120.0,
        "the bot to finish creating",
    )
    assert status == "Available", f"the new bot settled at {status!r}, expected 'Available'"
    loc = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lex.create_bot_locale(**loc, nluIntentConfidenceThreshold=0.40)
    _until(
        ctx,
        lambda: lex.describe_bot_locale(**loc)["botLocaleStatus"],
        lambda s: s != "Creating",
        120.0,
        "the locale to finish creating",
    )
    type_id = lex.create_slot_type(
        **loc,
        slotTypeName="CupSize",
        slotTypeValues=[{"sampleValue": {"value": "small"}}, {"sampleValue": {"value": "large"}}],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"},
    )["slotTypeId"]
    for drink, slot, utterances, label, invoke in (
        (
            "OrderCoffee",
            "CoffeeSize",
            ["I would like a coffee", "pour me a coffee"],
            _ON_LABEL,
            True,
        ),
        ("OrderTea", "TeaSize", ["brew me some tea", "a pot of tea please"], _OFF_LABEL, False),
    ):
        intent = {
            "intentName": drink,
            "sampleUtterances": [{"utterance": u} for u in utterances],
            "dialogCodeHook": {"enabled": True},
            "initialResponseSetting": {
                "codeHook": {
                    "active": False,
                    "enableCodeHookInvocation": True,
                    "postCodeHookSpecification": {},
                }
            },
        }
        intent_id = lex.create_intent(**loc, **intent)["intentId"]
        slot_id = lex.create_slot(
            **loc,
            intentId=intent_id,
            slotName=slot,
            slotTypeId=type_id,
            valueElicitationSetting={
                "slotConstraint": "Required",
                "promptSpecification": {
                    "messageGroups": [
                        {"message": {"plainTextMessage": {"value": "Small or large?"}}}
                    ],
                    "maxRetries": 2,
                    "allowInterrupt": True,
                },
                "slotCaptureSetting": {
                    "elicitationCodeHook": {
                        "enableCodeHookInvocation": invoke,
                        "invocationLabel": label,
                    },
                },
            },
        )["slotId"]
        lex.update_intent(
            **loc, intentId=intent_id, **intent, slotPriorities=[{"priority": 1, "slotId": slot_id}]
        )
    lex.build_bot_locale(**loc)
    built = _until(
        ctx,
        lambda: lex.describe_bot_locale(**loc),
        lambda d: d["botLocaleStatus"] not in _PENDING_BUILD,
        600.0,
        "the locale build",
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )
    return bot_id


def _draft_alias(lex, bot_id):
    """The one alias the service creates with the bot, which serves the DRAFT version."""
    found, token = [], None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        found += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(found) == 1, f"a new bot listed {len(found)} aliases, expected its one test alias"
    return found[0]


def _hook_lines(logs, group, session_id):
    """Every code-hook record the function logged for ``session_id``."""
    try:
        events = logs.filter_log_events(logGroupName=group, filterPattern=f'"{session_id}"')[
            "events"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    out = []
    for e in events:
        text = e["message"].strip()
        if text.startswith("{"):
            rec = json.loads(text)
            if rec.get("sessionId") == session_id:
                out.append(rec["codeHookSeen"])
    return out


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A slot retry hook with enableCodeHookInvocation false is treated as succeeded: Lex re-elicits
    without invoking the alias's Lambda function, while the same retry with it true invokes it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    lex = ctx.client("lexv2-models")
    rt = ctx.client("lexv2-runtime")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-teahook-")
    group = f"/aws/lambda/{fn_name}"
    bot_role = _bot_role(ctx, iam)
    fn_role = _function_role(ctx, iam, fn_name)
    ctx.on_cleanup(lambda: _reap_logs(ctx, logs, group))
    fn_arn = _create_function(ctx, lam, fn_name, fn_role)

    bot_id = _build_bot(ctx, lex, bot_role)
    alias = _draft_alias(lex, bot_id)
    alias_id = alias["botAliasId"]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="lex-alias-invoke",
        Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id,
        botAliasId=alias_id,
        botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={
            _LOCALE: {
                "enabled": True,
                "codeHookSpecification": {
                    "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}
                },
            }
        },
    )
    _until(
        ctx,
        lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
        lambda s: s == "Available",
        120.0,
        "the alias update to settle",
    )

    def talk(session_id, text):
        return rt.recognize_text(
            botId=bot_id, botAliasId=alias_id, localeId=_LOCALE, sessionId=session_id, text=text
        )["sessionState"]

    def labelled(state, label):
        recs = json.loads((state.get("sessionAttributes") or {}).get("codeHookCalls", "[]"))
        return [r for r in recs if r["label"] == label]

    # The disabled hook goes first, so the enabled twin's later log line bounds its absence.
    results = {}
    for opening_text, slot, label in (
        ("brew me some tea", "TeaSize", _OFF_LABEL),
        ("I would like a coffee", "CoffeeSize", _ON_LABEL),
    ):
        sid = ctx.unique_name("cup-")
        opening = talk(sid, opening_text)
        assert opening["dialogAction"].get("slotToElicit") == slot, (
            f"{opening_text!r} elicited {opening['dialogAction'].get('slotToElicit')!r}, "
            f"expected {slot!r}"
        )
        # 'enormous' is not a value of the slot type, so the capture fails and Lex re-elicits.
        missed = talk(sid, "enormous")
        assert missed["dialogAction"]["type"] == "ElicitSlot", (
            f"after an unrecognised {slot} the dialog action was "
            f"{missed['dialogAction']['type']!r}, expected 'ElicitSlot'"
        )
        assert missed["dialogAction"].get("slotToElicit") == slot, (
            f"the retry elicited {missed['dialogAction'].get('slotToElicit')!r}, expected {slot!r}"
        )
        results[label] = (sid, labelled(missed, label))

    on_sid, on_calls = results[_ON_LABEL]
    off_sid, off_calls = results[_OFF_LABEL]
    want = {"label": _ON_LABEL, "source": "DialogCodeHook", "size": None}
    assert on_calls == [want], (
        f"the enabled retry hook produced {on_calls!r}, expected one call {want!r}"
    )
    assert off_calls == [], (
        f"the retry hook with enableCodeHookInvocation false still reached the function: "
        f"{off_calls!r}"
    )

    # The function's own log is the read at the consumer: the enabled twin's line arriving is
    # the barrier after which the disabled session's absence is read.
    _until(
        ctx,
        lambda: [r for r in _hook_lines(logs, group, on_sid) if r["label"] == _ON_LABEL],
        bool,
        120.0,
        "the function's log of the enabled retry hook",
    )
    stray = [r for r in _hook_lines(logs, group, off_sid) if r["label"] == _OFF_LABEL]
    assert stray == [], f"the function logged the disabled retry hook: {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
