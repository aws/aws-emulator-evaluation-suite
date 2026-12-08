"""deleted-bot-alias-is-not-found-and-leaves-the-alias-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-bot-alias-is-not-found-and-leaves-the-alias-list"
GROUP = "alias-lifecycle"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"^[0-9A-Z]{10}$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/sim2real-")
_ASSUME_BY_LEX = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_NO_SUCH = "Failed to retrieve resource since it does not exist"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _poll(read, settled, what: str, limit_s: float = 180.0):
    """Re-run ``read`` until ``settled`` holds for its value; raise naming the last value."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {limit_s}s; last read {value!r}")
        time.sleep(2)


def _outcome(call):
    """``('ok', response)`` or ``('err', code, message)`` for one call, for use inside polls."""
    try:
        return ("ok", call())
    except ClientError as exc:
        return ("err", exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_bot(lex, bot_id: str) -> None:
    """DeleteBot, then wait until DescribeBot no longer finds it, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _outcome(lambda: lex.describe_bot(botId=bot_id)),
          lambda o: o[0] == "err" and o[1] == "ResourceNotFoundException",
          "the bot's deletion", 240.0)


def _drop_alias(lex, bot_id: str, alias_id: str) -> None:
    """DeleteBotAlias; an alias already gone answers PreconditionFailedException."""
    try:
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PreconditionFailedException":
            raise
        gone = _outcome(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id))
        if gone[0] != "err" or gone[1] != "ResourceNotFoundException":
            raise


def _alias_ids(lex, bot_id: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"botId": bot_id}
    while True:
        page = lex.list_bot_aliases(**kwargs)
        ids.update(s["botAliasId"] for s in page["botAliasSummaries"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _new_alias(ctx, lex, bot_id: str, name: str) -> str:
    made = lex.create_bot_alias(botId=bot_id, botAliasName=name, tags={"sim2real": CHECK})
    alias_id = made["botAliasId"]
    ctx.on_cleanup(lambda a=alias_id: _drop_alias(lex, bot_id, a))
    assert _ID.match(alias_id), f"CreateBotAlias returned an alias id shaped {alias_id!r}"
    assert made["botAliasStatus"] in ("Creating", "Available"), (
        f"CreateBotAlias answered status {made['botAliasStatus']!r}"
    )
    status = _poll(
        lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
        lambda s: s != "Creating", f"alias {name!r} leaving Creating",
    )
    assert status == "Available", f"alias {name!r} settled at {status!r}, expected 'Available'"
    return alias_id


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Once DeleteBotAlias settles, DescribeBotAlias answers 404 ResourceNotFoundException, the alias
    leaves ListBotAliases while its sibling stays, an update of it is refused, and its name is free.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteBotAlias.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role_name = ctx.unique_name("sim2real-lexalias-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_LEX,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN shaped {role_arn!r}"

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexalias-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned a bot id shaped {bot_id!r}"
    bot_status = _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                       lambda s: s != "Creating", "the bot leaving Creating")
    assert bot_status == "Available", f"the bot settled at {bot_status!r}, expected 'Available'"

    kept = _new_alias(ctx, lex, bot_id, "KeptAlias")
    doomed = _new_alias(ctx, lex, bot_id, "DoomedAlias")
    assert kept != doomed, "two CreateBotAlias calls returned the same alias id"
    listed = _poll(lambda: _alias_ids(lex, bot_id), lambda ids: {kept, doomed} <= ids,
                   "both aliases appearing in ListBotAliases")
    assert "TSTALIASID" in listed, f"ListBotAliases omits the built-in test alias: {sorted(listed)!r}"

    deleted = lex.delete_bot_alias(botId=bot_id, botAliasId=doomed)
    assert deleted["botAliasId"] == doomed and deleted["botId"] == bot_id, (
        "DeleteBotAlias echoed ids other than the ones it was given"
    )
    assert deleted["botAliasStatus"] == "Deleting", (
        f"DeleteBotAlias answered status {deleted['botAliasStatus']!r}, expected 'Deleting'"
    )

    after = _poll(lambda: _outcome(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=doomed)),
                  lambda o: o[0] == "err", "DescribeBotAlias refusing the deleted alias")
    assert after[1:] == ("ResourceNotFoundException", _NO_SUCH), (
        f"DescribeBotAlias of the deleted alias answered {after[1:]!r}"
    )

    remaining = _poll(lambda: _alias_ids(lex, bot_id), lambda ids: doomed not in ids,
                      "the deleted alias leaving ListBotAliases")
    assert kept in remaining, "the sibling alias vanished from ListBotAliases with the deleted one"
    kept_status = lex.describe_bot_alias(botId=bot_id, botAliasId=kept)["botAliasStatus"]
    assert kept_status == "Available", f"the sibling alias is {kept_status!r} after the delete"

    refused = _refusal(lambda: lex.update_bot_alias(
        botId=bot_id, botAliasId=doomed, botAliasName="DoomedAlias",
    ))
    assert refused == ("PreconditionFailedException", _NO_SUCH), (
        f"UpdateBotAlias of the deleted alias answered {refused!r}"
    )

    reborn = _new_alias(ctx, lex, bot_id, "DoomedAlias")
    assert reborn != doomed, "an alias created under the freed name reused the deleted alias id"
    final = _poll(lambda: _alias_ids(lex, bot_id), lambda ids: reborn in ids,
                  "the re-created alias appearing in ListBotAliases")
    assert doomed not in final, "the deleted alias id came back in ListBotAliases"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
