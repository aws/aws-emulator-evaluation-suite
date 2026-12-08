"""delete-bot-alias-rejects-the-built-in-test-alias."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bot-alias-rejects-the-built-in-test-alias"
GROUP = "alias-lifecycle"
SERVICES = ["lexv2-models"]

_TEST_ALIAS = "TSTALIASID"
_BOT_ID = re.compile(r"^[0-9A-Z]{10}$")
_ROLE_SHAPE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/sim2real-")
_LEX_MAY_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _rejection(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; returning normally fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _await(read, ok, what: str, limit_s: float = 180.0):
    cutoff = time.monotonic() + limit_s
    while True:
        cur = read()
        if ok(cur):
            return cur
        if time.monotonic() > cutoff:
            raise AssertionError(f"{what}: not reached in {limit_s}s, last value {cur!r}")
        time.sleep(2)


def _alias_state(lex, bot_id: str, alias_id: str):
    """The alias's status, or the error code DescribeBotAlias answers for it."""
    try:
        return lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _listed_aliases(lex, bot_id: str) -> dict[str, str]:
    """ListBotAliases as {alias id: alias name}, every page."""
    out: dict[str, str] = {}
    req = {"botId": bot_id}
    while True:
        page = lex.list_bot_aliases(**req)
        out.update({s["botAliasId"]: s["botAliasName"] for s in page["botAliasSummaries"]})
        if not page.get("nextToken"):
            return out
        req["nextToken"] = page["nextToken"]


def _unmake_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _unmake_bot(lex, bot_id: str) -> None:
    """DeleteBot, waiting until it is not found so the role it uses is deleted after it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def state() -> str:
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "gone"
            raise

    _await(state, lambda s: s == "gone", "bot deletion", 240.0)


def _unmake_alias(lex, bot_id: str, alias_id: str) -> None:
    """DeleteBotAlias; once the alias is deleted the call answers PreconditionFailedException."""
    try:
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PreconditionFailedException":
            raise
        if _alias_state(lex, bot_id, alias_id) != "ResourceNotFoundException":
            raise


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """DeleteBotAlias refuses the built-in TestBotAlias (TSTALIASID) with ValidationException, and the
    alias stays Available on DRAFT and listed, while a customer-created alias deletes normally.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/versions-aliases.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role_name = ctx.unique_name("sim2real-lextst-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LEX_MAY_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unmake_role(iam, role_name))
    assert _ROLE_SHAPE.match(role_arn), f"CreateRole returned an ARN shaped {role_arn!r}"

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lextst-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=180,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _unmake_bot(lex, bot_id))
    assert _BOT_ID.match(bot_id), f"CreateBot returned a bot id shaped {bot_id!r}"
    st = _await(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                lambda s: s != "Creating", "bot leaving Creating")
    assert st == "Available", f"the bot settled at {st!r}, expected 'Available'"

    own = lex.create_bot_alias(botId=bot_id, botAliasName="DisposableAlias",
                               tags={"sim2real": CHECK})["botAliasId"]
    ctx.on_cleanup(lambda: _unmake_alias(lex, bot_id, own))
    assert _BOT_ID.match(own), f"CreateBotAlias returned an alias id shaped {own!r}"
    own_state = _await(lambda: _alias_state(lex, bot_id, own), lambda s: s != "Creating",
                       "the created alias leaving Creating")
    assert own_state == "Available", f"the created alias settled at {own_state!r}"

    accepted = lex.delete_bot_alias(botId=bot_id, botAliasId=own)
    assert accepted["botAliasStatus"] == "Deleting", (
        f"deleting the created alias answered {accepted['botAliasStatus']!r}, expected 'Deleting'"
    )
    _await(lambda: _alias_state(lex, bot_id, own), lambda s: s == "ResourceNotFoundException",
           "the created alias becoming not found")

    refused = _rejection(lambda: lex.delete_bot_alias(botId=bot_id, botAliasId=_TEST_ALIAS))
    assert refused == ("ValidationException", "Cannot delete TestBotAlias"), (
        f"DeleteBotAlias of the built-in test alias answered {refused!r}"
    )

    test_alias = lex.describe_bot_alias(botId=bot_id, botAliasId=_TEST_ALIAS)
    assert test_alias["botAliasStatus"] == "Available", (
        f"after the refused delete the test alias is {test_alias['botAliasStatus']!r}"
    )
    assert (test_alias["botAliasName"], test_alias["botVersion"]) == ("TestBotAlias", "DRAFT"), (
        f"the test alias reads name {test_alias['botAliasName']!r} on version "
        f"{test_alias['botVersion']!r}, expected 'TestBotAlias' on 'DRAFT'"
    )
    listed = _await(lambda: _listed_aliases(lex, bot_id), lambda m: own not in m,
                    "the deleted alias leaving ListBotAliases")
    assert listed.get(_TEST_ALIAS) == "TestBotAlias", (
        f"ListBotAliases after the refused delete holds {listed!r}, without the test alias"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
