"""bot-network-describe-serves-members-and-error-logging."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'bot-network-describe-serves-members-and-error-logging'
GROUP = 'bot-network'
SERVICES = ['lexv2-models']

_LOCALE = "en_US"
_BUSY = ("Creating", "Versioning", "Importing", "Updating")
_ID_SHAPE = re.compile(r"[0-9A-Z]{10}")
_LEX_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, settled, label: str, budget_s: float):
    """Read until ``settled(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not settled after {budget_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _status_or_gone(lex, bot_id: str) -> str:
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "<gone>"
        raise


def _version_status(lex, bot_id: str, version: str) -> str:
    # A new version can read as not found for a moment after CreateBotVersion returns.
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "<absent>"
        raise


def _delete_bot(lex, bot_id: str, budget_s: float) -> None:
    """Wait out a version or import in progress, delete the bot, then wait until it is gone."""
    _poll(lambda: _status_or_gone(lex, bot_id), lambda s: s not in _BUSY,
          f"bot {bot_id} becoming deletable", budget_s)
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _status_or_gone(lex, bot_id), lambda s: s == "<gone>",
          f"deleting bot {bot_id}", budget_s)


def _make_bot(lex, **request) -> str:
    """CreateBot, retried a bounded number of times while the fresh role is not yet usable."""
    for attempt in range(8):
        try:
            return lex.create_bot(**request)["botId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateBot retries exhausted")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A BotNetwork created with one member bot, enabled error logging and an adult audience is
    served back by DescribeBot member by member, and ListBots filtered to networks lists it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateBot.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    left = ctx.time_left()
    wait_s = 180.0 if left is None else max(30.0, min(180.0, left / 4))

    role_name = ctx.unique_name("sim2real-lexnet-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LEX_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    member_name = ctx.unique_name("sim2real-lexnet-member-")
    member_id = _make_bot(lex, botName=member_name, roleArn=role_arn,
                          dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                          botTags={"sim2real": CHECK})
    ctx.on_cleanup(lambda b=member_id: _delete_bot(lex, b, wait_s))
    assert _ID_SHAPE.fullmatch(member_id), f"member bot id has an unexpected shape ({len(member_id)} chars)"
    member_state = _poll(lambda: _status_or_gone(lex, member_id),
                         lambda s: s not in ("Creating",), "member bot creation", wait_s)
    assert member_state == "Available", f"the member bot settled at {member_state!r}"

    lex.create_bot_locale(botId=member_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _poll(lambda: lex.describe_bot_locale(botId=member_id, botVersion="DRAFT",
                                          localeId=_LOCALE)["botLocaleStatus"],
          lambda s: s != "Creating", "member locale creation", wait_s)
    lex.create_intent(botId=member_id, botVersion="DRAFT", localeId=_LOCALE,
                      intentName="CheckItinerary",
                      sampleUtterances=[{"utterance": "show my itinerary"},
                                        {"utterance": "when does my flight leave"}])
    lex.build_bot_locale(botId=member_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _poll(lambda: lex.describe_bot_locale(botId=member_id, botVersion="DRAFT",
                                                  localeId=_LOCALE),
                  lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
                  "member locale build", 3 * wait_s)
    assert built["botLocaleStatus"] == "Built", (
        f"the member locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )
    version = lex.create_bot_version(
        botId=member_id, botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}},
    )["botVersion"]
    assert re.fullmatch(r"[1-9][0-9]{0,4}", version), f"CreateBotVersion minted version {version!r}"
    vstate = _poll(lambda: _version_status(lex, member_id, version),
                   lambda s: s not in ("<absent>", "Creating", "Versioning"),
                   "member version", 2 * wait_s)
    assert vstate == "Available", f"member version {version!r} settled at {vstate!r}"
    alias_name = ctx.unique_name("sim2real-lexnet-alias-")
    alias_id = lex.create_bot_alias(botId=member_id, botAliasName=alias_name, botVersion=version,
                                    botAliasLocaleSettings={_LOCALE: {"enabled": True}},
                                    tags={"sim2real": CHECK})["botAliasId"]
    ctx.on_cleanup(_teardown(lambda a=alias_id: lex.delete_bot_alias(
        botId=member_id, botAliasId=a, skipResourceInUseCheck=True), "ResourceNotFoundException"))
    assert _ID_SHAPE.fullmatch(alias_id), f"member alias id has an unexpected shape ({len(alias_id)} chars)"
    _poll(lambda: lex.describe_bot_alias(botId=member_id, botAliasId=alias_id)["botAliasStatus"],
          lambda s: s == "Available", "member alias", wait_s)

    members = [{
        "botMemberId": member_id,
        "botMemberName": member_name,
        "botMemberAliasId": alias_id,
        "botMemberAliasName": alias_name,
        "botMemberVersion": version,
    }]
    network_name = ctx.unique_name("sim2real-lexnet-")
    sent = {
        "botName": network_name,
        "description": "Routes travel questions to the itinerary bot.",
        "roleArn": role_arn,
        "dataPrivacy": {"childDirected": False},
        "idleSessionTTLInSeconds": 900,
        "botType": "BotNetwork",
        "botMembers": members,
        "errorLogSettings": {"enabled": True},
    }
    network_id = lex.create_bot(botTags={"sim2real": CHECK}, **sent)["botId"]
    ctx.on_cleanup(lambda b=network_id: _delete_bot(lex, b, wait_s))
    assert _ID_SHAPE.fullmatch(network_id), f"network bot id has an unexpected shape ({len(network_id)} chars)"
    assert network_id != member_id, "CreateBot returned the member's id for the network"

    described = _poll(lambda: lex.describe_bot(botId=network_id),
                      lambda d: d["botStatus"] != "Creating", "network bot creation", wait_s)
    assert described["botStatus"] == "Available", (
        f"the network settled at {described['botStatus']!r}: {described.get('failureReasons')!r}"
    )
    for member, value in sent.items():
        assert described.get(member) == value, (
            f"DescribeBot serves {member}={described.get(member)!r}; CreateBot set {value!r}"
        )

    networks, token = {}, None
    while True:
        page = lex.list_bots(
            filters=[{"name": "BotType", "values": ["BotNetwork"], "operator": "EQ"}],
            **({"nextToken": token} if token else {}),
        )
        networks.update({b["botId"]: b for b in page["botSummaries"]})
        token = page.get("nextToken")
        if not token:
            break
    assert network_id in networks, f"ListBots filtered to BotNetwork lists {len(networks)} bot(s), not the new network"
    assert member_id not in networks, "ListBots filtered to BotNetwork lists the plain member bot"
    row = networks[network_id]
    assert (row["botName"], row["botType"]) == (network_name, "BotNetwork"), (
        f"ListBots summarises the network as {row.get('botName')!r}/{row.get('botType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
