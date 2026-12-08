"""delete-bot-version-rejected-while-an-alias-uses-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bot-version-rejected-while-an-alias-uses-it"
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




def _built_version(ctx, lex) -> tuple[str, str]:
    """A bot with one built en_US locale and a version cut from it, each torn down with the check."""
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexbot-"),
        roleArn=_role(ctx),
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert re.fullmatch(r"[0-9A-Z]{10}", bot_id), f"CreateBot returned botId {bot_id!r}"
    _until(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] not in _BOT_MOVING,
           "the new bot", _budget(ctx, 120.0))
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
           lambda d: d["botLocaleStatus"] not in _LOCALE_MOVING, "the new locale", _budget(ctx, 120.0))
    lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName="BookTable",
                      sampleUtterances=[{"utterance": "book a table for dinner"}])
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
        lambda d: d["botLocaleStatus"] not in _LOCALE_MOVING, "the locale build", _budget(ctx, 400.0),
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the draft locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )
    version = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}},
    )["botVersion"]
    ctx.on_cleanup(lambda: _drop_version(lex, bot_id, version))
    assert re.fullmatch(r"[1-9][0-9]{0,4}", version), f"CreateBotVersion returned version {version!r}"
    _until(lambda: _version_status(lex, bot_id, version),
           lambda s: s is not None and s not in _BOT_MOVING, "the new version", _budget(ctx, 300.0))
    snap = lex.describe_bot_version(botId=bot_id, botVersion=version)
    assert snap["botStatus"] == "Available", (
        f"the version settled at {snap['botStatus']!r}: {snap.get('failureReasons')!r}"
    )
    return bot_id, version


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _alias_gone(lex, bot_id: str, alias_id: str) -> bool:
    try:
        lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


def _drop_alias(lex, bot_id: str, alias_id: str) -> None:
    """DeleteBotAlias; Lex answers a delete of an alias it no longer holds with this code and message."""
    try:
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) == (
                "PreconditionFailedException", "Failed to retrieve resource since it does not exist"):
            return
        raise


def _aliases_named(lex, bot_id: str, name: str) -> list[str]:
    """Ids of the bot's aliases called ``name``, read through every ListBotAliases page."""
    ids, kwargs = [], {"botId": bot_id}
    while True:
        page = lex.list_bot_aliases(**kwargs)
        ids += [a["botAliasId"] for a in page["botAliasSummaries"] if a["botAliasName"] == name]
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _drop_aliases_named(lex, bot_id: str, name: str) -> None:
    """Delete any alias a wrongly accepted CreateBotAlias left under ``name``."""
    if _bot_status(lex, bot_id) is None:
        return
    for alias_id in _aliases_named(lex, bot_id, name):
        _drop_alias(lex, bot_id, alias_id)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteBotVersion without skipResourceInUseCheck is refused while an alias points at the
    version, which stays Available; once the alias is deleted the same call removes the version,
    which then neither reads back nor accepts a new alias.
    """
    lex = ctx.client("lexv2-models")
    bot_id, version = _built_version(ctx, lex)
    alias_name = ctx.unique_name("sim2real-lexalias-")
    alias_id = lex.create_bot_alias(botId=bot_id, botAliasName=alias_name, botVersion=version,
                                    tags={"sim2real": CHECK})["botAliasId"]
    ctx.on_cleanup(lambda: _drop_alias(lex, bot_id, alias_id))
    assert re.fullmatch(r"[0-9A-Z]{10}", alias_id), f"CreateBotAlias returned id {alias_id!r}"
    alias = _until(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
                   lambda a: a["botAliasStatus"] != "Creating", "the new alias", _budget(ctx, 120.0))
    assert (alias["botAliasStatus"], alias["botVersion"]) == ("Available", version), (
        f"the alias reads status/version {(alias['botAliasStatus'], alias['botVersion'])!r}"
    )

    got = _refusal(lambda: lex.delete_bot_version(botId=bot_id, botVersion=version))
    assert got == ("ConflictException",
                   f"Resource in use: Bot version {version} is being used by existing bot alias"), (
        f"DeleteBotVersion of a version an alias uses answered {got!r}"
    )
    kept = lex.describe_bot_version(botId=bot_id, botVersion=version)
    assert kept["botStatus"] == "Available", (
        f"the refused delete left the version {kept['botStatus']!r}, expected Available"
    )
    still = lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    assert still["botVersion"] == version, f"the alias now points at {still['botVersion']!r}"

    lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    _until(lambda: _alias_gone(lex, bot_id, alias_id), bool, "the alias delete", _budget(ctx, 120.0))
    done = lex.delete_bot_version(botId=bot_id, botVersion=version)
    assert (done["botId"], done["botVersion"]) == (bot_id, version), (
        f"DeleteBotVersion answered {(done['botId'], done['botVersion'])!r}"
    )
    _until(lambda: _version_status(lex, bot_id, version), lambda s: s is None,
           "the version delete", _budget(ctx, 120.0))
    got = _refusal(lambda: lex.describe_bot_version(botId=bot_id, botVersion=version))
    assert got == (_GONE, "Failed to retrieve resource since it does not exist"), (
        f"DescribeBotVersion of the deleted version answered {got!r}"
    )

    # The deleted version is unusable as well as unreadable: a new alias cannot point at it.
    late_name = ctx.unique_name("sim2real-lexlate-")
    ctx.on_cleanup(lambda: _drop_aliases_named(lex, bot_id, late_name))
    got = _refusal(lambda: lex.create_bot_alias(botId=bot_id, botAliasName=late_name,
                                                botVersion=version, tags={"sim2real": CHECK}))
    assert got == ("PreconditionFailedException",
                   "Failed to retrieve parent resource since it does not exist"), (
        f"CreateBotAlias on the deleted version {version} answered {got!r}"
    )
    assert _aliases_named(lex, bot_id, late_name) == [], (
        "the refused CreateBotAlias left an alias under its name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
