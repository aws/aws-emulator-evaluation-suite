"""inactive-initial-response-code-hook-is-not-invoked."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inactive-initial-response-code-hook-is-not-invoked"
GROUP = "code-hook-invocation"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_LABEL = "OpeningStep"
# Two intents built from the same settings; only the initial-response code hook's active differs.
_INTENTS = {
    "TrackParcel": (True, ["track my parcel", "where is my parcel", "find my parcel"]),
    "RenewLicense": (False, ["renew my license", "extend my license", "license renewal"]),
}

# The function appends "<invocationSource>:<invocationLabel>" to the calls session attribute on
# every invocation; a dialog call delegates back to Lex, a fulfillment call closes the intent.
_FUNCTION_CODE = """
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    source = event.get("invocationSource", "")
    entry = source + ":" + (event.get("invocationLabel") or "")
    attrs["calls"] = (attrs["calls"] + "," + entry) if attrs.get("calls") else entry
    intent = dict(state["intent"])
    if source == "FulfillmentCodeHook":
        intent["state"] = "Fulfilled"
        action = {"type": "Close"}
    else:
        action = {"type": "Delegate"}
    return {"sessionState": {"dialogAction": action, "intent": intent,
                             "sessionAttributes": attrs}}
"""


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found):
    """Run undo(); only the named not-found codes mean the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete log group name until reads consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _poll_status(ctx, read, done, what, floor_s=30.0):
    """Poll read() until it returns a value in done; a Failed status or the deadline raises."""
    deadline = time.monotonic() + max(floor_s, min(300.0, _time_left(ctx) - 90.0))
    status = None
    while time.monotonic() < deadline:
        status = read()
        if status in done:
            return status
        assert status != "Failed", f"{what} reached status {status!r}"
        time.sleep(2)
    raise AssertionError(f"{what} is still {status!r}; expected one of {sorted(done)}")


def _service_role(ctx, principal, label):
    """An IAM role only the given service principal may assume, with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _until_role_usable(ctx, create, what):
    """Call create(), retrying while the new role is not yet assumable by the service."""
    delay = 1.0
    message = ""
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "InvalidParameterValueException",
                "ValidationException",
            ):
                raise
            message = exc.response["Error"]["Message"]
        if _time_left(ctx) < 60:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} kept refusing its new role: {message!r}")


def _function(ctx):
    """The fulfillment function, deployed from in-memory source; it may write no logs."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "lexfn")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _FUNCTION_CODE)
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    arn = _until_role_usable(
        ctx,
        lambda: lam.create_function(
            FunctionName=name,
            Runtime="python3.13",
            Handler="index.handler",
            Role=role,
            Code={"ZipFile": archive.getvalue()},
            Timeout=15,
            MemorySize=128,
            Tags={"sim2real": CHECK},
        )["FunctionArn"],
        f"CreateFunction {name}",
    )
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _drop_bot(lm, bot_id):
    """Delete the bot, then wait until DescribeBot no longer finds it."""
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
    raise AssertionError(f"bot {bot_id} still described 50s after DeleteBot")


def _draft_alias(lm, bot_id):
    """The bot's one alias that serves its DRAFT version."""
    found, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        found.extend(
            a["botAliasId"] for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"
        )
        token = page.get("nextToken")
        if not token:
            return found


def _bot(ctx, fn_name, fn_arn):
    """A built en_US bot with both intents, whose DRAFT alias runs the function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "lexbot")
    bot_name = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_id = _until_role_usable(
        ctx,
        lambda: lm.create_bot(
            botName=bot_name,
            roleArn=role,
            dataPrivacy={"childDirected": False},
            idleSessionTTLInSeconds=300,
            botTags={"sim2real": CHECK},
        )["botId"],
        f"CreateBot {bot_name}",
    )
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _poll_status(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.40
    )
    _poll_status(
        ctx,
        lambda: lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
            "botLocaleStatus"
        ],
        {"NotBuilt"},
        "locale",
    )
    for intent, (active, utterances) in _INTENTS.items():
        lm.create_intent(
            botId=bot_id,
            botVersion="DRAFT",
            localeId=_LOCALE,
            intentName=intent,
            sampleUtterances=[{"utterance": u} for u in utterances],
            dialogCodeHook={"enabled": True},
            initialResponseSetting={
                "codeHook": {
                    "active": active,
                    "enableCodeHookInvocation": True,
                    "invocationLabel": _LABEL,
                    "postCodeHookSpecification": {},
                }
            },
            fulfillmentCodeHook={"enabled": True, "active": True},
        )
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _poll_status(
        ctx,
        lambda: lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
            "botLocaleStatus"
        ],
        {"Built"},
        "locale build",
    )
    aliases = _draft_alias(lm, bot_id)
    assert len(aliases) == 1, f"the bot lists {len(aliases)} DRAFT aliases, expected exactly one"
    alias_id = aliases[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="lex-draft-alias",
        Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lm.update_bot_alias(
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
    _poll_status(
        ctx,
        lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
        {"Available"},
        "alias",
    )
    return bot_id, alias_id


def _turn(lr, target, session, text, intent):
    """One text turn; returns the function's call log after asserting the intent closed."""
    turn = lr.recognize_text(**target, sessionId=session, text=text)
    state = turn["sessionState"]
    got = (state.get("intent", {}).get("name"), state.get("intent", {}).get("state"))
    assert got == (intent, "Fulfilled"), (
        f"{text!r} ended as intent {got!r}, expected {intent!r} Fulfilled by the function"
    )
    calls = state.get("sessionAttributes", {}).get("calls", "")
    return calls.split(",") if calls else []


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An initial-response code hook with active false is not invoked; with active true it is.

    The fulfillment hook still runs for both intents, so the function is wired either way.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    bot_id, alias_id = _bot(ctx, fn_name, fn_arn)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    labelled = f"DialogCodeHook:{_LABEL}"

    active = _turn(lr, target, ctx.unique_name("s"), "track my parcel", "TrackParcel")
    assert active[:1] == [labelled], (
        f"the active intent logged calls {active!r}, expected its first call to be {labelled!r}"
    )
    assert active[-1:] == ["FulfillmentCodeHook:"], (
        f"the active intent logged calls {active!r}, expected the fulfillment call last"
    )

    inactive = _turn(lr, target, ctx.unique_name("s"), "renew my license", "RenewLicense")
    assert inactive[-1:] == ["FulfillmentCodeHook:"], (
        f"the inactive intent logged calls {inactive!r}, expected the fulfillment call last"
    )
    assert labelled not in inactive, (
        f"the inactive intent logged calls {inactive!r}: its initial-response code hook ran"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
