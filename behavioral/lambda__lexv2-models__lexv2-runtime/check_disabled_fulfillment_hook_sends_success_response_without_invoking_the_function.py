"""disabled-fulfillment-hook-sends-success-response-without-invoking-the-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-fulfillment-hook-sends-success-response-without-invoking-the-function"
GROUP = "code-hooks"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_HOOKED = "PayBill"
_HOOKED_SAMPLES = ("pay my bill", "i want to pay my bill", "settle my bill")
_PLAIN = "StoreHours"
_PLAIN_SAMPLES = ("what are your hours", "when are you open", "tell me your opening hours")
_PLAIN_DONE = "Opening hours request handled."

# Every invocation reports its session on the check's own queue before it answers.
_HANDLER = '''
import json
import os

import boto3

_SQS = boto3.client("sqs")


def handler(event, context):
    queue = os.environ["TRACE_QUEUE"]
    if "probe" in event:
        _SQS.send_message(QueueUrl=queue, MessageBody=json.dumps({"session": event["probe"]}))
        return {"sent": True}
    intent = dict(event["sessionState"]["intent"])
    _SQS.send_message(QueueUrl=queue, MessageBody=json.dumps(
        {"session": event["sessionId"], "intent": intent["name"],
         "source": event.get("invocationSource")}))
    intent["state"] = "Fulfilled"
    return {"sessionState": {"dialogAction": {"type": "Close"}, "intent": intent}}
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


def _latency(observe, *, budget_s=120.0, poll_s=1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s, *, factor=3.0, floor_s=10.0, poll_s=1.0):
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _trace_reader(sqs, url):
    """A reader that drains the trace queue and returns the reports for one session."""
    heard = []

    def for_session(session):
        def observe():
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
            for m in got.get("Messages", []):
                heard.append(json.loads(m["Body"]))
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            return [h for h in heard if h.get("session") == session]
        return observe

    return for_session


def _trace_queue(ctx):
    """The check's own queue the function reports each invocation on."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-trace-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    return url, arn


def _tracing_function(ctx, queue_url, queue_arn):
    """The code-hook function, allowed only to send to the trace queue."""
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    role_name = role_arn.rsplit("/", 1)[-1]
    iam.put_role_policy(RoleName=role_name, PolicyName="send-trace", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="send-trace"), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    arn = _until_role_usable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Environment={"Variables": {"TRACE_QUEUE": queue_url}},
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _until_function_can_send(ctx, fn_name, probe):
    """Invoke the function directly until its new send permission has taken effect."""
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _window(ctx, 90.0)
    delay, last = 1.0, None
    for _ in range(10):
        out = lam.invoke(FunctionName=fn_name, Payload=json.dumps({"probe": probe}).encode())
        body = out["Payload"].read().decode()
        if "FunctionError" not in out:
            return
        last = body[:300]
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the function could not send to its queue: {last!r}")


def _plain_intent(hook_on):
    """The StoreHours definition, its fulfillment hook on or off."""
    return {"intentName": _PLAIN,
            "sampleUtterances": [{"utterance": u} for u in _PLAIN_SAMPLES],
            "fulfillmentCodeHook": {"enabled": hook_on, "postFulfillmentStatusSpecification": {
                "successResponse": {"messageGroups": [{"message": {"plainTextMessage": {
                    "value": _PLAIN_DONE}}}], "allowInterrupt": False}}}}


def _build(ctx, lm, bot_id):
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _settle(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"Built"}, "locale build", cap_s=420.0)


def _wired_bot(ctx, fn_name, fn_arn):
    """A built bot with a hooked and an unhooked intent; returns (bot, alias, unhooked id)."""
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
    lm.create_intent(intentName=_HOOKED, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                     sampleUtterances=[{"utterance": u} for u in _HOOKED_SAMPLES],
                     fulfillmentCodeHook={"enabled": True})
    plain_id = lm.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                                **_plain_intent(False))["intentId"]
    _build(ctx, lm, bot_id)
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
    return bot_id, alias["botAliasId"], plain_id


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


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With its fulfillment code hook disabled, an intent gets its success response and stays
    ReadyForFulfillment, and the function is never invoked for it.

    A hooked intent on the same alias reaches the function; enabling the hook makes it reach it too.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/intent-fulfillment.html
    """
    lr = ctx.client("lexv2-runtime")
    lm = ctx.client("lexv2-models")
    sqs = ctx.client("sqs")
    queue_url, queue_arn = _trace_queue(ctx)
    fn_name, fn_arn = _tracing_function(ctx, queue_url, queue_arn)
    reports = _trace_reader(sqs, queue_url)
    probe = ctx.unique_name("probe-")
    _until_function_can_send(ctx, fn_name, probe)
    _latency(reports(probe))
    bot_id, alias_id, plain_id = _wired_bot(ctx, fn_name, fn_arn)
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    _until_lex_can_invoke(ctx, lr, where, "settle my bill")

    hooked = ctx.unique_name("sim2real-sess-")
    turn = lr.recognize_text(**where, sessionId=hooked, text="pay my bill")
    intent = turn["sessionState"]["intent"]
    assert (intent["name"], intent["state"]) == (_HOOKED, "Fulfilled"), (
        f"the hooked turn ended {intent['name']!r}/{intent['state']!r}, expected "
        f"{_HOOKED!r}/'Fulfilled'"
    )
    latency, seen = _latency(reports(hooked))
    assert all((s.get("intent"), s.get("source")) == (_HOOKED, "FulfillmentCodeHook")
               for s in seen), (
        f"the hooked turn's invocations reported {seen!r}, expected {_HOOKED!r} fulfillment"
    )

    plain = ctx.unique_name("sim2real-sess-")
    turn = lr.recognize_text(**where, sessionId=plain, text="what are your hours")
    intent = turn["sessionState"]["intent"]
    # With no fulfillment run, the intent is left ready for the client to fulfil.
    assert (intent["name"], intent["state"]) == (_PLAIN, "ReadyForFulfillment"), (
        f"the unhooked turn ended {intent['name']!r}/{intent['state']!r}, expected "
        f"{_PLAIN!r}/'ReadyForFulfillment'; the turn was {turn['sessionState']!r}"
    )
    said = [m.get("content") for m in turn.get("messages", [])]
    assert _PLAIN_DONE in said, (
        f"the unhooked turn said {said!r}; a disabled hook counts as a successful one, so the "
        f"success response {_PLAIN_DONE!r} is due; the turn was {turn['sessionState']!r}"
    )
    stray = _absent_for(reports(plain), latency)
    assert stray == [], f"the disabled hook still invoked the function: {stray!r}"

    lm.update_intent(intentId=plain_id, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                     **_plain_intent(True))
    _build(ctx, lm, bot_id)
    enabled = ctx.unique_name("sim2real-sess-")
    turn = lr.recognize_text(**where, sessionId=enabled, text="what are your hours")
    assert turn["sessionState"]["intent"]["state"] == "Fulfilled", (
        f"with the hook enabled the turn ended {turn['sessionState']['intent']['state']!r}"
    )
    _, seen = _latency(reports(enabled))
    assert {s.get("intent") for s in seen} == {_PLAIN}, (
        f"with the hook enabled the function reported {seen!r}, expected {_PLAIN!r}"
    )
    # Every report read so far is kept, so this covers the whole run since the unhooked turn.
    late = reports(plain)()
    assert late == [], f"the unhooked turn's session was reported after all: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
