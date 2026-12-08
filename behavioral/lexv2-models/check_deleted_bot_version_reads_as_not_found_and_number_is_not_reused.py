"""deleted-bot-version-reads-as-not-found-and-number-is-not-reused."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-bot-version-reads-as-not-found-and-number-is-not-reused"
GROUP = "versioning"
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
_MISSING = ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist")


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


def _refusal(call):
    """(code, message) of the ClientError call() raises; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded and returned {out!r}")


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
    """The version's botStatus, or None while DescribeBotVersion does not find it."""
    try:
        return lex.describe_bot_version(botId=bot_id, botVersion=number)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return None
        raise


def _versions(lex, bot_id: str) -> set:
    found, paging = set(), {}
    while True:
        page = lex.list_bot_versions(botId=bot_id, maxResults=10, **paging)
        found |= {v["botVersion"] for v in page["botVersionSummaries"]}
        if not page.get("nextToken"):
            return found
        paging = {"nextToken": page["nextToken"]}


def _cut(ctx, lex, bot_id: str) -> str:
    """Cut a numbered version from DRAFT and wait until it reads Available."""
    out = lex.create_bot_version(
        botId=bot_id, botVersionLocaleSpecification={_LOC: {"sourceBotVersion": "DRAFT"}},
    )
    number = out["botVersion"]
    assert re.fullmatch(r"[0-9]+", number), f"CreateBotVersion returned version {number!r}"
    state = _settle(lambda: _version_state(lex, bot_id, number),
                    lambda s: s not in (None, "Creating", "Versioning"),
                    f"version {number} settling", _budget(ctx, 300.0))
    assert state == "Available", f"version {number} settled at {state!r}, expected 'Available'"
    return number


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """After DeleteBotVersion, DescribeBotVersion and the version's locale read as
    ResourceNotFoundException and ListBotVersions drops it, DRAFT stays Built, and the next
    version cut gets a new number rather than reusing the deleted one.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lexver-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real lex version delete", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-verbot-")
    bot_id = lex.create_bot(
        botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK},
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
        botId=bot_id, botVersion="DRAFT", localeId=_LOC, intentName="CheckWeather",
        sampleUtterances=[{"utterance": "what is the weather"},
                          {"utterance": "will it rain today"}],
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

    first = _cut(ctx, lex, bot_id)
    read = lex.describe_bot_version(botId=bot_id, botVersion=first)
    assert (read["botName"], read["botVersion"]) == (bot_name, first), (
        f"DescribeBotVersion read version {read['botVersion']!r} of a bot named as created: "
        f"{read['botName'] == bot_name}"
    )

    dropped = lex.delete_bot_version(botId=bot_id, botVersion=first)
    assert (dropped["botVersion"], dropped["botStatus"]) == (first, "Deleting"), (
        f"DeleteBotVersion answered version {dropped['botVersion']!r} status "
        f"{dropped['botStatus']!r}, expected the deleted version 'Deleting'"
    )
    _settle(lambda: _version_state(lex, bot_id, first), lambda s: s is None,
            f"version {first} disappearing", _budget(ctx, 180.0))

    got = _refusal(lambda: lex.describe_bot_version(botId=bot_id, botVersion=first))
    assert got == _MISSING, f"DescribeBotVersion of the deleted version answered {got!r}"
    got = _refusal(lambda: lex.describe_bot_locale(botId=bot_id, botVersion=first,
                                                   localeId=_LOC))
    assert got == _MISSING, f"DescribeBotLocale under the deleted version answered {got!r}"

    listed = _settle(lambda: _versions(lex, bot_id), lambda v: first not in v,
                     "ListBotVersions dropping the deleted version", _budget(ctx, 60.0))
    assert listed <= {"DRAFT"}, f"ListBotVersions still lists {sorted(listed)!r}"

    draft = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC)
    assert draft["botLocaleStatus"] == "Built", (
        f"deleting a version moved the DRAFT locale to {draft['botLocaleStatus']!r}"
    )

    second = _cut(ctx, lex, bot_id)
    assert int(second) > int(first), (
        f"the version cut after deleting version {first} was numbered {second!r}; a deleted "
        "number must not be handed out again"
    )
    got = _refusal(lambda: lex.describe_bot_version(botId=bot_id, botVersion=first))
    assert got == _MISSING, f"after the new cut, the deleted version answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
