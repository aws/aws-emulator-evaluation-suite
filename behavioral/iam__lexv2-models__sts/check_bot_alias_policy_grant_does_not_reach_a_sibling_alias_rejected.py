"""bot-alias-policy-grant-does-not-reach-a-sibling-alias-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-alias-policy-grant-does-not-reach-a-sibling-alias-rejected"
GROUP = "resource-policy"
SERVICES = ["iam", "lexv2-models", "sts"]

_SESSION = "alias-remover"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises.

    A token minted moments ago may not be recognised yet, so that one answer is retried.
    """
    for attempt in range(8):
        try:
            got = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "UnrecognizedClientException" and attempt < 7:
                time.sleep(min(1.5 * 2 ** attempt, 20))
                continue
            return err["Code"], err.get("Message", "")
        raise AssertionError(f"the call was expected to be refused but returned {got!r}")
    raise AssertionError("no answer after the bounded retries")


def _once_allowed(fn):
    """``fn()`` once the grant it relies on applies; a refusal is retried a bounded number of times."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    raise AssertionError("no answer after the bounded retries")


def _poll(ctx, probe, what: str):
    """First truthy ``probe()``; reads now, then every 2 s, bounded by the check's budget."""
    left = ctx.time_left()
    limit = 240.0 if left is None else max(20.0, min(240.0, left - 90.0))
    end = time.monotonic() + limit
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {limit:.0f} s")
        time.sleep(2)


def _role(iam, account: str, name: str, trusted: dict) -> str:
    """Create the role and return its ARN, checked to be this account's role of that name."""
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Principal": trusted, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{account}:role/{re.escape(name)}", arn or ""), (
        f"CreateRole answered an ARN that is not this account's role {name!r}")
    return arn


def _remove_bot(lex, bot_id: str) -> None:
    """Delete the bot with its aliases unless it is already gone, then wait for DescribeBot to stop
    finding it."""
    try:
        lex.describe_bot(botId=bot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    end = time.monotonic() + 45
    while time.monotonic() < end:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still described 45 s after DeleteBot")


def _drop_alias(lex, bot_id: str, alias_id: str) -> None:
    """Delete the alias unless DescribeBotAlias already reports it gone."""
    try:
        lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id, skipResourceInUseCheck=True)


def _alias_ids(lex, bot_id: str) -> list:
    """Every alias id ListBotAliases returns for the bot, following nextToken."""
    ids, token = [], None
    for _ in range(20):
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        ids += [s["botAliasId"] for s in page.get("botAliasSummaries", [])]
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListBotAliases kept returning nextToken after 20 pages")


def _alias_state(lex, bot_id: str, alias_id: str) -> str:
    return lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy on one bot alias authorizes only that alias: the granted session's DescribeBotAlias and
    DeleteBotAlias on a sibling alias of the same bot are refused and it survives, while the same
    session's DeleteBotAlias on the granted alias removes it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    runtime_role = ctx.unique_name("sim2real-xsvc-lexrt-")
    runtime_arn = _role(iam, ctx.account, runtime_role, {"Service": "lexv2.amazonaws.com"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runtime_role), "NoSuchEntity"))
    part = runtime_arn.split(":")[1]

    remover = ctx.unique_name("sim2real-xsvc-lexrm-")
    remover_arn = _role(iam, ctx.account, remover, {"AWS": f"arn:{part}:iam::{ctx.account}:root"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=remover), "NoSuchEntity"))

    bot_id = None
    for attempt in range(10):  # Lex refuses a runtime role it cannot see yet
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-aliassib-"), roleArn=runtime_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK})["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lex, b))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", bot_id or ""), (
        "CreateBot answered a botId that is not 10 letters and digits")
    _poll(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"] == "Available", "bot Available")

    aliases = {}
    for label in ("granted", "sibling"):
        made = lex.create_bot_alias(botAliasName=label, botId=bot_id, tags={"sim2real": CHECK})
        aliases[label] = made["botAliasId"]
        ctx.on_cleanup(lambda a=made["botAliasId"]: _drop_alias(lex, bot_id, a))
        got_id = aliases[label] or ""
        assert re.fullmatch(r"[0-9a-zA-Z]{10}", got_id) and got_id != "TSTALIASID", (
            f"CreateBotAlias for {label!r} answered a botAliasId that is not 10 letters and digits")
    assert aliases["granted"] != aliases["sibling"], (
        "the two CreateBotAlias calls answered the same botAliasId")
    for label, alias_id in aliases.items():
        _poll(ctx, lambda a=alias_id: _alias_state(lex, bot_id, a) == "Available",
              f"alias {label} Available")
    arn_of = {label: f"arn:{part}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{a}"
              for label, a in aliases.items()}

    grant = {"Version": "2012-10-17", "Statement": [{
        "Sid": "RemoverOnGrantedAlias", "Effect": "Allow", "Principal": {"AWS": remover_arn},
        "Action": ["lex:DescribeBotAlias", "lex:DeleteBotAlias", "lex:DeleteResourcePolicy"],
        "Resource": arn_of["granted"]}]}
    for attempt in range(10):  # the new role is not yet a principal Lex accepts
        try:
            lex.create_resource_policy(resourceArn=arn_of["granted"], policy=json.dumps(grant))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lex.delete_resource_policy(resourceArn=arn_of["granted"]),
                             "ResourceNotFoundException"))

    sts = ctx.client("sts")
    assumed = None
    for attempt in range(10):  # the remover role's trust policy propagates
        try:
            assumed = sts.assume_role(RoleArn=remover_arn, RoleSessionName=_SESSION,
                                      DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    c = assumed["Credentials"]
    as_remover = ctx.client("lexv2-models", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    who = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
            rf"arn:{part}:sts::{ctx.account}:assumed-role/{re.escape(remover)}/{_SESSION}",
            who or ""), "AssumeRole answered an AssumedRoleUser ARN of another form"

    # The grant is in force before the sibling is probed: the session reads the granted alias.
    seen = _once_allowed(lambda: as_remover.describe_bot_alias(
        botId=bot_id, botAliasId=aliases["granted"]))
    assert seen["botAliasName"] == "granted", (
        f"the session read alias name {seen.get('botAliasName')!r} through the grant")

    for action, call in (("DescribeBotAlias", as_remover.describe_bot_alias),
                         ("DeleteBotAlias", as_remover.delete_bot_alias)):
        got = _denial(lambda f=call: f(botId=bot_id, botAliasId=aliases["sibling"]))
        want = ("AccessDeniedException",
                f"User: {who} is not authorized to perform: lex:{action} on resource: "
                f"{arn_of['sibling']} because no identity-based policy allows the lex:{action} action")
        assert got == want, f"{action} on the sibling alias answered {got!r}, expected {want!r}"
    sibling_state = _alias_state(lex, bot_id, aliases["sibling"])
    assert sibling_state == "Available", f"after the refused delete the sibling is {sibling_state!r}"

    _once_allowed(lambda: as_remover.delete_bot_alias(botId=bot_id, botAliasId=aliases["granted"]))

    def granted_gone() -> bool:
        try:
            lex.describe_bot_alias(botId=bot_id, botAliasId=aliases["granted"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, granted_gone, "the granted alias to disappear after the session deleted it")
    listed = _alias_ids(lex, bot_id)
    assert aliases["sibling"] in listed and aliases["granted"] not in listed, (
        f"ListBotAliases after the session's delete lists {sorted(listed)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
