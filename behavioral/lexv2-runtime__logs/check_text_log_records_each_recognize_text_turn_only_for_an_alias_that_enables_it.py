"""text-log-records-each-recognize-text-turn-only-for-an-alias-that-enables-it."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "text-log-records-each-recognize-text-turn-only-for-an-alias-that-enables-it"
GROUP = "conversation-logs"
SERVICES = ["lexv2-runtime", "logs"]

_LOCALE = "en_US"
_INTENT = "TrackParcel"
_PHRASES = ["track my parcel", "where is my parcel", "find my package"]


def _left(ctx, cap_s: float) -> float:
    """A wait capped by the check's remaining budget, never under a small floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 45.0))


def _undo(fn, *gone):
    """Cleanup that calls fn(); the resource's not-found codes count as deleted, all else raises."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_for(ctx, read, want, label, cap_s=240.0):
    """Read until the value is one of ``want``; a Failed value or the deadline raises."""
    stop = time.monotonic() + _left(ctx, cap_s)
    seen = None
    while True:
        seen = read()
        if seen in want:
            return seen
        assert seen != "Failed", f"{label} reached Failed"
        if time.monotonic() > stop:
            raise AssertionError(f"{label} stayed {seen!r}, waiting for {sorted(want)!r}")
        time.sleep(2)


def _with_new_role(ctx, call, code, label):
    """Run call(), retrying the refusal a just-created role gets until IAM has propagated it."""
    pause, last = 1.0, None
    for _ in range(9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            last = exc.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{label} kept refusing the new role: {last!r}")


def _clear_log_group(logs, name, cap_s=90.0):
    """Delete the function's log group until three reads in a row no longer list it."""
    stop = time.monotonic() + cap_s
    absent = 0
    while absent < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {cap_s}s")
            time.sleep(2)


def _service_role(ctx, service, label):
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_bot(lm, bot_id, cap_s=180.0):
    """DeleteBot once the bot has left a transitional state, then wait until it is not found."""
    stop = time.monotonic() + cap_s
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("Creating", "Versioning", "Importing", "Updating"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"bot still {status!r} after {cap_s}s; not deleted")
        time.sleep(2)
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"bot still described {cap_s}s after its delete")


def _version_status(lm, bot_id, version):
    """The version's status, or Pending while DescribeBotVersion does not find it yet."""
    try:
        return lm.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "Pending"
        raise


def _records(logs, group, session):
    """Every text-log record in the group that names this session."""
    found, token = [], None
    while True:
        page = logs.filter_log_events(logGroupName=group, filterPattern=f'"{session}"',
                                      **({"nextToken": token} if token else {}))
        found += [json.loads(e["message"]) for e in page.get("events", [])]
        token = page.get("nextToken")
        if not token:
            return found


def _turn_records(ctx, logs, group, session, probes, cap_s=240.0):
    """(seconds, records) until a record carrying each probe's request attribute is readable."""
    began = time.monotonic()
    stop = began + _left(ctx, cap_s)
    while True:
        found = _records(logs, group, session)
        heard = {(e.get("requestAttributes") or {}).get("probe") for e in found}
        if set(probes) <= heard:
            return time.monotonic() - began, found
        if time.monotonic() > stop:
            raise AssertionError(f"within {cap_s}s the group logged {len(heard & set(probes))} "
                                 f"of the session's {len(probes)} turns")
        time.sleep(2)


def _absent_over(logs, group, session, window_s):
    """Everything the group records for the session over window_s seconds."""
    stop = time.monotonic() + window_s
    while True:
        found = _records(logs, group, session)
        if found or time.monotonic() >= stop:
            return found
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each RecognizeText turn on an alias with text logs enabled is written to its log group with
    the session, transcript, operation and request attributes; a twin alias on the same bot version
    with text logs disabled writes none.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/conversation-logs.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/conversation-logs-cw.html
    """
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")

    group = ctx.unique_name("/sim2real-xsvc/lex-turns-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _clear_log_group(logs, g))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "parcel-bot")
    role_name = bot_role.rsplit("/", 1)[-1]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"{group_arn}:*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="text-logs",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name,
                                                        PolicyName="text-logs"),
                         "NoSuchEntity"))

    bot_id = _with_new_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-parcel-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "ValidationException", "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _wait_for(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")

    loc = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**loc, nluIntentConfidenceThreshold=0.40)
    _wait_for(ctx, lambda: lm.describe_bot_locale(**loc)["botLocaleStatus"], {"NotBuilt"},
              "locale")
    lm.create_intent(**loc, intentName=_INTENT,
                     sampleUtterances=[{"utterance": p} for p in _PHRASES])
    lm.build_bot_locale(**loc)
    _wait_for(ctx, lambda: lm.describe_bot_locale(**loc)["botLocaleStatus"], {"Built"},
              "locale build", cap_s=480.0)

    version = lm.create_bot_version(botId=bot_id, botVersionLocaleSpecification={
        _LOCALE: {"sourceBotVersion": "DRAFT"}})["botVersion"]
    _wait_for(ctx, lambda: _version_status(lm, bot_id, version), {"Available"},
              "bot version", cap_s=480.0)

    def destination(on):
        return {"textLogSettings": [{"enabled": on, "destination": {"cloudWatch": {
            "cloudWatchLogGroupArn": group_arn, "logPrefix": "turns"}}}]}

    aliases = {}
    for label, on in (("loud", True), ("quiet", False)):
        aliases[label] = lm.create_bot_alias(
            botId=bot_id, botAliasName=label, botVersion=version,
            botAliasLocaleSettings={_LOCALE: {"enabled": True}},
            conversationLogSettings=destination(on), tags={"sim2real": CHECK})["botAliasId"]
    for alias in aliases.values():
        _wait_for(ctx, lambda a=alias: lm.describe_bot_alias(botId=bot_id, botAliasId=a)
                  ["botAliasStatus"], {"Available"}, "alias")
    loud, quiet = aliases["loud"], aliases["quiet"]

    heard = ctx.unique_name("parcel-")
    sent = {}
    for text in _PHRASES[:2]:
        probe = uuid.uuid4().hex[:10]
        turn = lr.recognize_text(botId=bot_id, botAliasId=loud, localeId=_LOCALE,
                                 sessionId=heard, text=text, requestAttributes={"probe": probe})
        matched = turn["sessionState"]["intent"]["name"]
        assert matched == _INTENT, f"the turn {text!r} matched {matched!r}, expected {_INTENT!r}"
        sent[probe] = text

    latency, found = _turn_records(ctx, logs, group, heard, sent)
    for probe, text in sent.items():
        entry = next(e for e in found if (e.get("requestAttributes") or {}).get("probe") == probe)
        seen = {
            "sessionId": entry.get("sessionId"),
            "operationName": entry.get("operationName"),
            "inputTranscript": entry.get("inputTranscript"),
            "inputMode": entry.get("inputMode"),
            "intent": ((entry.get("sessionState") or {}).get("intent") or {}).get("name"),
            "bot": {k: (entry.get("bot") or {}).get(k) for k in ("id", "aliasId", "localeId",
                                                                 "version")},
        }
        want = {
            "sessionId": heard, "operationName": "RecognizeText", "inputTranscript": text,
            "inputMode": "Text", "intent": _INTENT,
            "bot": {"id": bot_id, "aliasId": loud, "localeId": _LOCALE, "version": version},
        }
        assert seen == want, f"the text-log record of {text!r} reads {seen!r}, expected {want!r}"

    unheard = ctx.unique_name("parcel-")
    other = lr.recognize_text(botId=bot_id, botAliasId=quiet, localeId=_LOCALE,
                              sessionId=unheard, text=_PHRASES[0])
    assert other["sessionState"]["intent"]["name"] == _INTENT, (
        f"the unlogged alias matched {other['sessionState']['intent']['name']!r}")
    leaked = _absent_over(logs, group, unheard, max(10.0, 3 * latency))
    assert leaked == [], f"the alias with text logs disabled wrote {len(leaked)} record(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
