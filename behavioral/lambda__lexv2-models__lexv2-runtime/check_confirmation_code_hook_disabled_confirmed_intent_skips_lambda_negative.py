"""confirmation-code-hook-disabled-confirmed-intent-skips-lambda-negative."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirmation-code-hook-disabled-confirmed-intent-skips-lambda-negative"
GROUP = "code-hook-invocation"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_TEST_ALIAS = "TSTALIASID"
_STILL_BUILDING = {"Creating", "Building", "Processing", "ReadyExpressTesting", "NotBuilt"}

# Each run of the handler appends what its event carried to a session attribute and hands the
# turn back to Lex, so the attribute lists every invocation of the session and nothing else.
_HANDLER = '''
import json

def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    intent = dict(state.get("intent") or {})
    log = json.loads(attrs.get("hook_log", "[]"))
    log.append({
        "label": event.get("invocationLabel"),
        "source": event.get("invocationSource"),
        "intent": intent.get("name"),
        "confirmation": intent.get("confirmationState"),
    })
    attrs["hook_log"] = json.dumps(log)
    return {
        "sessionState": {
            "sessionAttributes": attrs,
            "dialogAction": {"type": "Delegate"},
            "intent": intent,
        }
    }
'''


def _budget(ctx, cap: float, floor: float = 20.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 30.0))


def _until(ctx, read, ready, cap: float, what: str):
    """Read until ``ready(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read was {value!r}")
        time.sleep(2)


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _clear_log_group(ctx, logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + _budget(ctx, 60.0, floor=10.0)
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} kept reappearing after deletes")
        time.sleep(2)


def _role(ctx, iam, service: str, label: str, inline: dict | None) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="speech", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_gone(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="speech"), "NoSuchEntity"))
    return arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _clear_log_group(ctx, logs, f"/aws/lambda/{n}"))
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s != "Pending", 120.0, "the function to leave Pending")
    return arn


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _budget(ctx, 120.0, floor=15.0)
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bot still describes after its delete")
        time.sleep(2)


def _bot(ctx, lex, role_arn: str) -> str:
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lex, b))
    status = _until(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s not in ("Creating",), 180.0, "the bot to become available")
    assert status == "Available", f"bot settled at {status!r}, expected 'Available'"
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(ctx, lambda: lex.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s != "Creating", 180.0, "the locale to be created")
    return bot_id


def _intent(lex, bot_id: str, name: str, noun: str, confirm_hook: bool) -> None:
    """An intent whose opening and confirmation steps each name a code hook label."""
    def step(label: str, enabled: bool) -> dict:
        return {"active": True, "enableCodeHookInvocation": enabled, "invocationLabel": label,
                "postCodeHookSpecification": {}}

    lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=name,
        sampleUtterances=[{"utterance": f"reserve a {noun}"},
                          {"utterance": f"I need a {noun} reserved"}],
        dialogCodeHook={"enabled": True},
        initialResponseSetting={"codeHook": step(f"{noun}Opening", True)},
        intentConfirmationSetting={
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {
                    "value": f"Shall I reserve the {noun}?"}}}],
                "maxRetries": 1,
            },
            "codeHook": step(f"{noun}Confirmed", confirm_hook),
        },
    )


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A confirmed intent runs the Lambda confirmation code hook only where that hook enables
    invocation; with it disabled Lex skips the function and fulfils as if the hook succeeded.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/paths-code-hook.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    lex, rt = ctx.client("lexv2-models"), ctx.client("lexv2-runtime")

    speech = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}]}
    lex_role = _role(ctx, iam, "lexv2.amazonaws.com", "lexbot", speech)
    fn_role = _role(ctx, iam, "lambda.amazonaws.com", "lexfn", None)
    fn_arn = _function(ctx, lam, logs, fn_role)
    bot_id = _bot(ctx, lex, lex_role)

    # Twin intents, identical but for the confirmation hook's enableCodeHookInvocation.
    _intent(lex, bot_id, "ReserveDesk", "desk", True)
    _intent(lex, bot_id, "ReserveLocker", "locker", False)
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(ctx, lambda: lex.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s not in _STILL_BUILDING, 600.0, "the locale build")
    assert built == "Built", f"locale build ended {built!r}, expected 'Built'"

    alias_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{_TEST_ALIAS}"
    lam.add_permission(FunctionName=fn_arn, StatementId="lex-test-alias",
                       Action="lambda:InvokeFunction", Principal="lexv2.amazonaws.com",
                       SourceArn=alias_arn)
    lex.update_bot_alias(
        botId=bot_id, botAliasId=_TEST_ALIAS, botAliasName="TestBotAlias", botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _until(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_TEST_ALIAS)
           ["botAliasStatus"], lambda s: s == "Available", 120.0, "the test alias update")

    def converse(noun: str) -> tuple[dict, list]:
        session = ctx.unique_name("s")
        opened = rt.recognize_text(botId=bot_id, botAliasId=_TEST_ALIAS, localeId=_LOCALE,
                                   sessionId=session, text=f"reserve a {noun}")["sessionState"]
        action = opened["dialogAction"]["type"]
        assert action == "ConfirmIntent", (
            f"the {noun} opening turn ended with {action!r}, expected 'ConfirmIntent'")
        done = rt.recognize_text(botId=bot_id, botAliasId=_TEST_ALIAS, localeId=_LOCALE,
                                 sessionId=session, text="yes")["sessionState"]
        stored = rt.get_session(botId=bot_id, botAliasId=_TEST_ALIAS, localeId=_LOCALE,
                                sessionId=session)["sessionState"]
        log = json.loads((stored.get("sessionAttributes") or {}).get("hook_log", "[]"))
        return done, log

    # Enabled twin: the opening hook and the confirmation hook both reach the function.
    desk_done, desk_log = converse("desk")
    desk_labels = [e["label"] for e in desk_log]
    assert desk_labels[:1] == ["deskOpening"] and desk_labels.count("deskConfirmed") == 1, (
        f"desk invocations were {desk_labels!r}, expected the opening hook first and the "
        "confirmation hook once")
    confirmed = desk_log[desk_labels.index("deskConfirmed")]
    assert confirmed["source"] == "DialogCodeHook" and confirmed["intent"] == "ReserveDesk", (
        f"the confirmation invocation carried {confirmed!r}")
    assert confirmed["confirmation"] == "Confirmed", (
        f"confirmation hook saw confirmationState {confirmed['confirmation']!r}, expected Confirmed")
    assert desk_done["intent"]["confirmationState"] == "Confirmed", (
        f"desk intent ended {desk_done['intent']!r}, expected confirmationState Confirmed")

    # Disabled twin: the same function still serves the opening hook, never the confirmation.
    locker_done, locker_log = converse("locker")
    locker_labels = [e["label"] for e in locker_log]
    assert locker_labels[:1] == ["lockerOpening"], (
        f"locker invocations were {locker_labels!r}, expected the opening hook first")
    assert "lockerConfirmed" not in locker_labels, (
        f"locker invocations were {locker_labels!r}; a disabled confirmation hook must not run")
    # The twins differ only in the confirmation hook, so that run is the only extra one.
    assert len(locker_labels) == len(desk_labels) - 1, (
        f"locker invocations {locker_labels!r} and desk invocations {desk_labels!r} differ by more "
        "than the confirmation hook")
    assert locker_done["intent"]["confirmationState"] == "Confirmed", (
        f"locker intent ended {locker_done['intent']!r}, expected confirmationState Confirmed")
    assert locker_done["intent"]["state"] == desk_done["intent"]["state"], (
        f"the skipped hook left the intent {locker_done['intent']['state']!r}, while the run hook "
        f"left it {desk_done['intent']['state']!r}; a disabled hook acts as a successful one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
