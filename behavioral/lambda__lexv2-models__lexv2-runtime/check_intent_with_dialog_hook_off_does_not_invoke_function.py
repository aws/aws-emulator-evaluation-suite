"""intent-with-dialog-hook-off-does-not-invoke-function."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intent-with-dialog-hook-off-does-not-invoke-function"
GROUP = "code-hooks"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENTS = [
    ("Greet", ["hello there", "good morning bot", "hi bot"], False),
    ("OrderTea", ["I would like some tea", "order a green tea", "brew me a cup of tea"], True),
]

# The hook counts its own calls in a session attribute, which the session carries across turns.
_HOOK_SOURCE = """
def handler(event, context):
    state = event.get("sessionState") or {}
    intent = state.get("intent") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["hookCalls"] = str(int(attrs.get("hookCalls", "0")) + 1)
    attrs["hookIntent"] = str(intent.get("name"))
    return {
        "sessionState": {
            "dialogAction": {"type": "Delegate"},
            "intent": {"name": intent.get("name"), "slots": intent.get("slots") or {},
                       "state": "InProgress"},
            "sessionAttributes": attrs,
        }
    }
"""


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _left(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, never under a 20 s floor."""
    return max(20.0, min(cap, _time_left(ctx) - 90.0))


def _poll(read, ready, budget_s: float, what: str):
    """Read until ``ready(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(
                lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException"
            )()
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _role(ctx, iam, service: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _hook_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HOOK_SOURCE)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str) -> str:
    """Create the hook function, retrying while its new role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _hook_zip()
    deadline = time.monotonic() + _left(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": code},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if (
                exc.response["Error"]["Code"] != "InvalidParameterValueException"
                or attempt == 9
                or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    _poll(
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active",
        _left(ctx, 90.0),
        "function Active",
    )
    return arn


def _delete_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until DescribeBot no longer finds it."""
    _teardown(
        lambda: lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
        "ResourceNotFoundException",
    )()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bot still {status!r} {budget_s:.0f}s after DeleteBot")
        time.sleep(2)


def _bot(ctx, lex, role_arn: str) -> str:
    """Create a bot under the given role, retrying while the role is not yet usable."""
    deadline = time.monotonic() + _left(ctx, 90.0)
    for attempt in range(10):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-bot-"),
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if (
                exc.response["Error"]["Code"] != "ValidationException"
                or attempt == 9
                or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(lambda b=bot_id: _delete_bot(lex, b, 50.0))
    _poll(
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s == "Available",
        _left(ctx, 120.0),
        "bot Available",
    )
    return bot_id


def _locale_status(lex, bot_id: str) -> str:
    status = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
        "botLocaleStatus"
    ]
    if status == "Failed":
        raise AssertionError("the bot locale reached Failed")
    return status


def _attach_hook(ctx, lex, lam, bot_id: str, fn_arn: str) -> str:
    """Grant the bot's test alias invoke on the function, then point the alias at it."""
    aliases = []
    token = None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"a new bot should carry one alias, found {len(aliases)}"
    alias_id, alias_name = aliases[0]["botAliasId"], aliases[0]["botAliasName"]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="lex-test-alias",
        Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id,
        botAliasId=alias_id,
        botAliasName=alias_name,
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
    _poll(
        lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
        lambda s: s == "Available",
        _left(ctx, 60.0),
        "bot alias Available",
    )
    return alias_id


def _say(ctx, rt, bot_id: str, alias_id: str, session_id: str, text: str) -> dict:
    """One turn; a 424 while the new invoke grant propagates is retried."""
    deadline = time.monotonic() + _left(ctx, 60.0)
    for attempt in range(8):
        try:
            return rt.recognize_text(
                botId=bot_id, botAliasId=alias_id, localeId=_LOCALE, sessionId=session_id, text=text
            )
        except ClientError as exc:
            if (
                exc.response["Error"]["Code"] != "DependencyFailedException"
                or attempt == 7
                or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    raise AssertionError("unreachable")


def _attrs(answer: dict) -> dict:
    return dict(answer["sessionState"].get("sessionAttributes") or {})


def _intent(answer: dict) -> str:
    return answer["sessionState"]["intent"]["name"]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lex invokes the alias's function only for an intent whose dialog code hook is enabled: a
    turn on an intent with it off leaves no call, while the hooked intent's turn is counted once.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-console.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    lex = ctx.client("lexv2-models")
    rt = ctx.client("lexv2-runtime")

    fn_arn = _function(ctx, lam, logs, _role(ctx, iam, "lambda.amazonaws.com"))
    bot_id = _bot(ctx, lex, _role(ctx, iam, "lexv2.amazonaws.com"))
    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.40
    )
    _poll(
        lambda: _locale_status(lex, bot_id),
        lambda s: s == "NotBuilt",
        _left(ctx, 120.0),
        "locale NotBuilt",
    )
    for intent_name, utterances, hooked in _INTENTS:
        lex.create_intent(
            botId=bot_id,
            botVersion="DRAFT",
            localeId=_LOCALE,
            intentName=intent_name,
            sampleUtterances=[{"utterance": u} for u in utterances],
            dialogCodeHook={"enabled": hooked},
        )
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _poll(
        lambda: _locale_status(lex, bot_id),
        lambda s: s == "Built",
        _left(ctx, 420.0),
        "locale Built",
    )
    alias_id = _attach_hook(ctx, lex, lam, bot_id, fn_arn)

    control = _say(
        ctx, rt, bot_id, alias_id, ctx.unique_name("sim2real-xsvc-s-"), "I would like some tea"
    )
    assert _intent(control) == "OrderTea", f"the control turn matched {_intent(control)!r}"
    assert _attrs(control).get("hookCalls") == "1", (
        f"the hooked intent's turn left attributes {_attrs(control)!r}; expected one hook call"
    )

    session = ctx.unique_name("sim2real-xsvc-s-")
    greet = _say(ctx, rt, bot_id, alias_id, session, "hello there")
    assert _intent(greet) == "Greet", f"the unhooked turn matched {_intent(greet)!r}"
    assert "hookCalls" not in _attrs(greet), (
        f"the function ran for Greet, whose dialog code hook is off: {_attrs(greet)!r}"
    )

    tea = _say(ctx, rt, bot_id, alias_id, session, "I would like some tea")
    assert _intent(tea) == "OrderTea", f"the hooked turn matched {_intent(tea)!r}"
    assert (_attrs(tea).get("hookCalls"), _attrs(tea).get("hookIntent")) == ("1", "OrderTea"), (
        f"after one unhooked and one hooked turn the session holds {_attrs(tea)!r}; expected "
        "exactly the one call the hooked intent made"
    )

    again = _say(ctx, rt, bot_id, alias_id, session, "hello there")
    assert _intent(again) == "Greet", f"the second unhooked turn matched {_intent(again)!r}"
    assert _attrs(again).get("hookCalls") == "1", (
        f"a second Greet turn changed the hook count: {_attrs(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
