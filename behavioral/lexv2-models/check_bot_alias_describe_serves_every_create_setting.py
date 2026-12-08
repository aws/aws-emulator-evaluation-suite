"""bot-alias-describe-serves-every-create-setting."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-alias-describe-serves-every-create-setting"
GROUP = "aliases"
SERVICES = ["lexv2-models"]

_LOC = "en_US"
_ID = re.compile(r"^[0-9A-Z]{10}$")
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_GONE = ("ResourceNotFoundException",)
_BUSY = ("Creating", "Updating", "Versioning", "Importing", "Deleting")


def _budget(ctx, cap: float) -> float:
    """A wait bounded by the runner's remaining time when it reports one."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _settle(read, done, what: str, budget_s: float):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _quiet(undo, *gone: str):
    """A teardown that ignores only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot once it is idle and wait until DescribeBot no longer finds it."""
    deadline = time.monotonic() + _budget(ctx, 50.0)
    sent = False
    while time.monotonic() < deadline:
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if not sent and status not in _BUSY:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
            sent = True
        time.sleep(2)
    raise AssertionError(f"bot still present after its delete; sent={sent}")


def _version_state(lex, bot_id: str, number: str):
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=number)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return None
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeBotAlias serves each member CreateBotAlias set (name, description, version, locale,
    text-log destination and sentiment flag) with the value given, and ListBotAliases lists it.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/lex-alias-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_quiet(lambda: logs.delete_log_group(logGroupName=group),
                          "ResourceNotFoundException"))
    described = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    group_arn = next(g["arn"] for g in described if g["logGroupName"] == group)
    group_arn = group_arn[:-2] if group_arn.endswith(":*") else group_arn
    assert re.fullmatch(rf"arn:aws[a-z-]*:logs:{ctx.region}:{ctx.account}:log-group:{re.escape(group)}",
                        group_arn), "the log group ARN is not a logs log-group ARN of this account"

    role = ctx.unique_name("sim2real-lexalias-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real lex alias settings", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="alias-runtime", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{group_arn}:*"},
            {"Effect": "Allow", "Action": "comprehend:DetectSentiment", "Resource": "*"},
        ],
    }))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=role, PolicyName="alias-runtime"),
                          "NoSuchEntity"))

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-aliasbot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _remove_bot(ctx, lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 upper alphanumerics"
    state = _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s != "Creating", "the bot leaving Creating", _budget(ctx, 120.0))
    assert state == "Available", f"the new bot settled at {state!r}, expected 'Available'"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC,
                          nluIntentConfidenceThreshold=0.4)
    _settle(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                            localeId=_LOC)["botLocaleStatus"],
            lambda s: s != "Creating", "the locale leaving Creating", _budget(ctx, 120.0))
    lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOC, intentName="TrackParcel",
        sampleUtterances=[{"utterance": "where is my parcel"},
                          {"utterance": "track my delivery"}],
    )
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC)
    built = _settle(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC),
        lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
        "the DRAFT build finishing", _budget(ctx, 600.0),
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the DRAFT build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )
    number = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={_LOC: {"sourceBotVersion": "DRAFT"}},
    )["botVersion"]
    vstate = _settle(lambda: _version_state(lex, bot_id, number),
                     lambda s: s not in (None, "Creating", "Versioning"),
                     "the version settling", _budget(ctx, 300.0))
    assert vstate == "Available", f"version {number!r} settled at {vstate!r}"

    alias_name = ctx.unique_name("sim2real-alias-")
    sent = {
        "botAliasName": alias_name,
        "description": "parcel tracking, sentiment on",
        "botVersion": number,
        "botAliasLocaleSettings": {_LOC: {"enabled": True}},
        "conversationLogSettings": {"textLogSettings": [{
            "enabled": True,
            "destination": {"cloudWatch": {"cloudWatchLogGroupArn": group_arn,
                                           "logPrefix": "parcel/"}},
        }]},
        "sentimentAnalysisSettings": {"detectSentiment": True},
    }
    made = lex.create_bot_alias(botId=bot_id, tags={"sim2real": CHECK}, **sent)
    alias_id = made["botAliasId"]
    assert _ID.match(alias_id), f"CreateBotAlias returned botAliasId {alias_id!r}"
    assert made["botAliasStatus"] in ("Creating", "Available"), (
        f"CreateBotAlias answered status {made['botAliasStatus']!r}"
    )

    alias = _settle(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
                    lambda d: d["botAliasStatus"] != "Creating", "the alias leaving Creating",
                    _budget(ctx, 120.0))
    assert alias["botAliasStatus"] == "Available", (
        f"the alias settled at {alias['botAliasStatus']!r}, expected 'Available'"
    )
    assert (alias["botId"], alias["botAliasId"]) == (bot_id, alias_id), (
        "DescribeBotAlias names a different bot or alias than the one created"
    )
    for member, value in sent.items():
        assert alias.get(member) == value, (
            f"DescribeBotAlias serves {member}={alias.get(member)!r}; CreateBotAlias set {value!r}"
        )

    listed, paging = {}, {}
    while True:
        page = lex.list_bot_aliases(botId=bot_id, maxResults=10, **paging)
        listed.update({a["botAliasId"]: a for a in page["botAliasSummaries"]})
        if not page.get("nextToken"):
            break
        paging = {"nextToken": page["nextToken"]}
    assert alias_id in listed, f"ListBotAliases lists {len(listed)} alias(es) without the new one"
    row = listed[alias_id]
    assert (row["botAliasName"], row["botVersion"], row["description"]) == (
        alias_name, number, sent["description"]
    ), f"ListBotAliases summarises the alias as {row['botVersion']!r}/{row['description']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
