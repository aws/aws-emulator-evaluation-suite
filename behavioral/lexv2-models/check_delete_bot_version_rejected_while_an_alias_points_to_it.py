"""delete-bot-version-rejected-while-an-alias-points-to-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bot-version-rejected-while-an-alias-points-to-it"
GROUP = "versioning"
SERVICES = ["lexv2-models"]

_LEX_PRINCIPAL_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_LOCALE = "en_GB"
_BUILD_WAIT_S = 600
_SHORT_WAIT_S = 240
# A build moves through these before it settles on Built or Failed.
_BUILDING = ("Creating", "Building", "Processing", "ReadyExpressTesting")


def _window(ctx, cap: float) -> float:
    """How long a wait may run now: ``cap``, under the runner's deadline, at least 30 s."""
    left = ctx.time_left()
    return max(30.0, min(cap, (left if left is not None else cap) - 90.0))


def _settle(read, stop, wait_s: float, what: str):
    deadline = time.monotonic() + wait_s
    while True:
        current = read()
        if stop(current):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {wait_s:.0f}s for {what}; the last read was {current!r}")
        time.sleep(2)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` when ``fn`` is refused; raises if it succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it answered {reply!r}")


def _bot_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexver-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LEX_PRINCIPAL_TRUST),
        Description="sim2real role for a versioned bot",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _remove() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove)
    return arn


def _wipe_bot(ctx, lex, bot_id: str) -> None:
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _exists():
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _settle(_exists, lambda e: not e, _window(ctx, 180), "the bot to be deleted")


def _version_status(lex, bot_id: str, version: str):
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=version)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _alias_status(lex, bot_id: str, alias_id: str):
    try:
        return lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _versions(lex, bot_id: str) -> set[str]:
    found: set[str] = set()
    kwargs = {"botId": bot_id, "maxResults": 50}
    while True:
        page = lex.list_bot_versions(**kwargs)
        found |= {s["botVersion"] for s in page["botVersionSummaries"]}
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteBotVersion is refused while an alias points to the version, which stays Available;
    once the alias is deleted the same call succeeds and the version leaves every read.
    """
    lex = ctx.client("lexv2-models")
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-versionbot-"),
        roleArn=_bot_role(ctx),
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _wipe_bot(ctx, lex, bot_id))
    state = _settle(
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        _window(ctx, _SHORT_WAIT_S),
        "the bot leaving Creating",
    )
    assert state == "Available", f"the bot settled at {state!r}, expected 'Available'"

    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, nluIntentConfidenceThreshold=0.45
    )
    _settle(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)[
            "botLocaleStatus"
        ],
        lambda s: s != "Creating",
        _window(ctx, _SHORT_WAIT_S),
        "the locale leaving Creating",
    )
    lex.create_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=_LOCALE,
        intentName="TrackParcel",
        sampleUtterances=[
            {"utterance": "where is my parcel"},
            {"utterance": "track my delivery"},
            {"utterance": "has my package shipped"},
        ],
    )
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _settle(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
        lambda d: d["botLocaleStatus"] not in _BUILDING,
        _window(ctx, _BUILD_WAIT_S),
        "the locale build to settle",
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the build settled at {built['botLocaleStatus']!r} ({built.get('failureReasons')!r})"
    )

    version = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={_LOCALE: {"sourceBotVersion": "DRAFT"}}
    )["botVersion"]
    ready = _settle(
        lambda: _version_status(lex, bot_id, version),
        lambda s: s not in (None, "Creating", "Versioning"),
        _window(ctx, _SHORT_WAIT_S),
        f"version {version} becoming readable and settling",
    )
    assert ready == "Available", f"version {version} settled at {ready!r}, expected 'Available'"

    alias_id = lex.create_bot_alias(
        botId=bot_id,
        botAliasName="production",
        botVersion=version,
        tags={"sim2real": CHECK},
    )["botAliasId"]

    def _alias_teardown() -> None:
        if _alias_status(lex, bot_id, alias_id) in (None, "Deleting"):
            return
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id, skipResourceInUseCheck=True)

    ctx.on_cleanup(_alias_teardown)
    alias_state = _settle(
        lambda: _alias_status(lex, bot_id, alias_id),
        lambda s: s not in (None, "Creating"),
        _window(ctx, _SHORT_WAIT_S),
        "the alias settling",
    )
    assert alias_state == "Available", f"the alias settled at {alias_state!r}, expected 'Available'"

    code, message = _refused(lambda: lex.delete_bot_version(botId=bot_id, botVersion=version))
    assert (code, message) == (
        "ConflictException",
        f"Resource in use: Bot version {version} is being used by existing bot alias",
    ), (
        f"deleting a version an alias points to gave {code!r}: {message!r}"
    )
    still = _version_status(lex, bot_id, version)
    assert still == "Available", f"after the refused delete the version reads {still!r}"
    assert version in _versions(lex, bot_id), "the refused delete removed the version from ListBotVersions"

    lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    _settle(
        lambda: _alias_status(lex, bot_id, alias_id),
        lambda s: s is None,
        _window(ctx, _SHORT_WAIT_S),
        "the alias to be deleted",
    )

    gone = lex.delete_bot_version(botId=bot_id, botVersion=version)
    assert (gone["botId"], gone["botVersion"]) == (bot_id, version), (
        f"DeleteBotVersion echoed version {gone.get('botVersion')!r}, expected {version!r}"
    )
    assert gone["botStatus"] in ("Available", "Deleting"), (
        f"DeleteBotVersion returned botStatus {gone['botStatus']!r}"
    )
    _settle(
        lambda: _version_status(lex, bot_id, version),
        lambda s: s is None,
        _window(ctx, _SHORT_WAIT_S),
        "DescribeBotVersion to stop finding the deleted version",
    )
    code, message = _refused(lambda: lex.describe_bot_version(botId=bot_id, botVersion=version))
    assert (code, message) == (
        "ResourceNotFoundException",
        "Failed to retrieve resource since it does not exist",
    ), f"describing the deleted version gave {code!r}: {message!r}"
    left = _settle(
        lambda: _versions(lex, bot_id),
        lambda vs: version not in vs,
        _window(ctx, 60),
        "ListBotVersions dropping the deleted version",
    )
    assert version not in left, "ListBotVersions still serves the deleted version"
    draft = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert draft["botLocaleStatus"] == "Built", (
        f"deleting version {version} left the DRAFT locale at {draft['botLocaleStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
