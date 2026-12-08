"""bot-version-keeps-its-description-and-settings-after-draft-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-version-keeps-its-description-and-settings-after-draft-update"
GROUP = "versioning"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BOT_MOVING = ("Creating", "Updating", "Versioning", "Importing")
_LOCALE_MOVING = ("Creating", "Building", "ReadyExpressTesting", "Processing", "Importing")
_GONE = "ResourceNotFoundException"


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by what the runner leaves this check, keeping room for teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(5.0, min(want_s, left - 60.0))


def _until(read, settled, what: str, budget_s: float):
    """Read until ``settled(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _version_status(lex, bot_id: str, version: str):
    """The version's status, or None while Lex does not know it (just after CreateBotVersion)."""
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _drop_version(lex, bot_id: str, version: str) -> None:
    """DeleteBotVersion once the bot has finished versioning; a version already gone is done."""
    _until(lambda: _bot_status(lex, bot_id), lambda s: s not in _BOT_MOVING, "the bot", 240.0)
    try:
        lex.delete_bot_version(botId=bot_id, botVersion=version, skipResourceInUseCheck=True)
    except ClientError as exc:
        err = exc.response["Error"]
        # Lex answers a delete of a version it no longer holds with this code and message.
        if (err["Code"], err["Message"]) == (
                "PreconditionFailedException", "Failed to retrieve resource since it does not exist"):
            return
        raise


def _bot_status(lex, bot_id: str):
    """The bot's status, or None once Lex no longer knows it."""
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _drop_bot(lex, bot_id: str) -> None:
    """Wait out a version in progress (DeleteBot refuses then), delete, and wait until it is gone."""
    if _until(lambda: _bot_status(lex, bot_id), lambda s: s not in _BOT_MOVING, "the bot", 240.0):
        try:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
    _until(lambda: _bot_status(lex, bot_id), lambda s: s is None, "the bot delete", 120.0)


def _role(ctx) -> str:
    """A role only Lex may assume; Lex needs no permission to build and version a text bot."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexrole-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bot version keeps the description CreateBotVersion gave it and the idle-session TTL and
    data-privacy setting of the moment it was cut: DescribeBotVersion and ListBotVersions serve
    them after the draft changes all three.
    """
    lex = ctx.client("lexv2-models")
    role_arn = _role(ctx)
    bot_name = ctx.unique_name("sim2real-lexver-")
    draft_description = "draft settings before the version"
    version_description = "first published snapshot of the coffee bot"

    bot_id = lex.create_bot(
        botName=bot_name,
        description=draft_description,
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert re.fullmatch(r"[0-9A-Z]{10}", bot_id), f"CreateBot returned botId {bot_id!r}"
    bot = _until(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] not in _BOT_MOVING,
                 "the new bot", _budget(ctx, 120.0))
    assert bot["botStatus"] == "Available", f"the new bot settled at {bot['botStatus']!r}"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
           lambda d: d["botLocaleStatus"] not in _LOCALE_MOVING, "the new locale", _budget(ctx, 120.0))
    lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName="OrderCoffee",
                      sampleUtterances=[{"utterance": "I would like a coffee"}])
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
        lambda d: d["botLocaleStatus"] not in _LOCALE_MOVING, "the locale build", _budget(ctx, 400.0),
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the draft locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )

    made = lex.create_bot_version(
        botId=bot_id,
        description=version_description,
        botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}},
    )
    version = made["botVersion"]
    ctx.on_cleanup(lambda: _drop_version(lex, bot_id, version))
    assert re.fullmatch(r"[1-9][0-9]{0,4}", version), f"CreateBotVersion returned version {version!r}"
    assert (made["botId"], made["description"]) == (bot_id, version_description), (
        f"CreateBotVersion answered botId/description {(made['botId'], made['description'])!r}"
    )
    assert made["botVersionLocaleSpecification"] == {_LOCALE: {"sourceBotVersion": "DRAFT"}}, (
        f"CreateBotVersion answered locales {made['botVersionLocaleSpecification']!r}"
    )

    _until(lambda: _version_status(lex, bot_id, version),
           lambda s: s is not None and s not in _BOT_MOVING, "the new version", _budget(ctx, 300.0))
    snap = lex.describe_bot_version(botId=bot_id, botVersion=version)
    assert snap["botStatus"] == "Available", (
        f"the version settled at {snap['botStatus']!r}: {snap.get('failureReasons')!r}"
    )
    assert (snap["botId"], snap["botVersion"], snap["botName"]) == (bot_id, version, bot_name), (
        f"DescribeBotVersion names {(snap['botId'], snap['botVersion'], snap['botName'])!r}"
    )
    assert snap["description"] == version_description, (
        f"DescribeBotVersion description {snap.get('description')!r}, expected the version's own "
        f"{version_description!r} rather than the bot's"
    )
    assert snap["roleArn"] == role_arn, "DescribeBotVersion serves a role other than the bot's"
    assert snap["idleSessionTTLInSeconds"] == 300, (
        f"the version reports idleSessionTTLInSeconds {snap['idleSessionTTLInSeconds']!r}, expected 300"
    )
    assert snap["dataPrivacy"] == {"childDirected": False}, f"dataPrivacy {snap['dataPrivacy']!r}"

    # Change the draft after the version was cut: the version must not follow it.
    lex.update_bot(botId=bot_id, botName=bot_name, description="draft settings after the version",
                   roleArn=role_arn, dataPrivacy={"childDirected": True}, idleSessionTTLInSeconds=900)
    draft = _until(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] not in _BOT_MOVING,
                   "the draft update", _budget(ctx, 120.0))
    drafted = (draft["idleSessionTTLInSeconds"], draft["description"], draft["dataPrivacy"])
    assert drafted == (900, "draft settings after the version", {"childDirected": True}), (
        f"the draft reads TTL/description/dataPrivacy {drafted!r}"
    )
    again = lex.describe_bot_version(botId=bot_id, botVersion=version)
    kept = (again["idleSessionTTLInSeconds"], again.get("description"), again["dataPrivacy"])
    assert kept == (300, version_description, {"childDirected": False}), (
        f"after the draft update version {version} reads TTL/description/dataPrivacy {kept!r}, "
        f"expected (300, {version_description!r}, {{'childDirected': False}})"
    )

    listed, kwargs = [], {"botId": bot_id}
    while True:
        page = lex.list_bot_versions(**kwargs)
        listed.extend(s for s in page["botVersionSummaries"] if s["botVersion"] == version)
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    assert len(listed) == 1, f"ListBotVersions lists version {version} {len(listed)} time(s)"
    row = listed[0]
    assert (row["botName"], row["description"], row["botStatus"]) == (
        bot_name, version_description, "Available"), (
        f"ListBotVersions serves name/description/status "
        f"{(row['botName'], row.get('description'), row['botStatus'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
