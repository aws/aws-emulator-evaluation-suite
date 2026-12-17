"""bot-alias-policy-lets-a-role-session-read-and-update-only-that-alias."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-alias-policy-lets-a-role-session-read-and-update-only-that-alias"
GROUP = "resource-policy"
SERVICES = ["iam", "lexv2-models", "sts"]

_SESSION = "alias-operator"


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


def _alias_state(lex, bot_id: str, alias_id: str) -> str:
    return lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"]


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bot alias policy grants a role's sessions DescribeBotAlias and UpdateBotAlias on that alias
    with no identity policy; before it both are refused, on a sibling alias of the same bot both stay
    refused, and DeleteBotAlias, left out, stays refused.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    runtime_role = ctx.unique_name("sim2real-xsvc-lexrt-")
    runtime_arn = _role(iam, ctx.account, runtime_role, {"Service": "lexv2.amazonaws.com"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runtime_role), "NoSuchEntity"))
    part = runtime_arn.split(":")[1]

    operator = ctx.unique_name("sim2real-xsvc-lexop-")
    operator_arn = _role(iam, ctx.account, operator, {"AWS": f"arn:{part}:iam::{ctx.account}:root"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=operator), "NoSuchEntity"))

    bot_id = None
    for attempt in range(10):  # Lex refuses a runtime role it cannot see yet
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-aliaspol-"), roleArn=runtime_arn,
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

    original = "before the session edits it"
    made = {}
    for name in ("operated", "untouched"):
        made[name] = lex.create_bot_alias(botAliasName=name, botId=bot_id, description=original,
                                          tags={"sim2real": CHECK})["botAliasId"]
        ctx.on_cleanup(lambda a=made[name]: _drop_alias(lex, bot_id, a))
        assert re.fullmatch(r"[0-9a-zA-Z]{10}", made[name] or "") and made[name] != "TSTALIASID", (
            f"CreateBotAlias for {name!r} answered a botAliasId that is not 10 letters and digits")
    alias_name, alias_id = "operated", made["operated"]
    sibling_id = made["untouched"]
    assert sibling_id != alias_id, "the two CreateBotAlias calls answered the same botAliasId"
    for a in (alias_id, sibling_id):
        _poll(ctx, lambda a=a: _alias_state(lex, bot_id, a) == "Available", "alias Available")
    alias_arn = f"arn:{part}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}"
    sibling_arn = f"arn:{part}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{sibling_id}"

    sts = ctx.client("sts")
    assumed = None
    for attempt in range(10):  # the operator role's trust policy propagates
        try:
            assumed = sts.assume_role(RoleArn=operator_arn, RoleSessionName=_SESSION,
                                      DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    c = assumed["Credentials"]
    as_operator = ctx.client("lexv2-models", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    who = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
            rf"arn:{part}:sts::{ctx.account}:assumed-role/{re.escape(operator)}/{_SESSION}",
            who or ""), "AssumeRole answered an AssumedRoleUser ARN of another form"

    def refused(action: str, arn: str = alias_arn) -> tuple[str, str]:
        return ("AccessDeniedException",
                f"User: {who} is not authorized to perform: lex:{action} on resource: {arn} "
                f"because no identity-based policy allows the lex:{action} action")

    def describe():
        return as_operator.describe_bot_alias(botId=bot_id, botAliasId=alias_id)

    def update(target: str, name: str):
        return as_operator.update_bot_alias(
            botAliasId=target, botAliasName=name, botId=bot_id, description=edited)

    def owner_description(target: str):
        return lex.describe_bot_alias(botId=bot_id, botAliasId=target).get("description")

    edited = "edited by the granted session"
    before = _denial(describe)
    assert before == refused("DescribeBotAlias"), (
        f"DescribeBotAlias by a session with no grant answered {before!r}")
    before_update = _denial(lambda: update(alias_id, alias_name))
    assert before_update == refused("UpdateBotAlias"), (
        f"UpdateBotAlias by a session with no grant answered {before_update!r}")
    kept = owner_description(alias_id)
    assert kept == original, f"after the refused update the owner reads description {kept!r}"

    grant = {"Version": "2012-10-17", "Statement": [{
        "Sid": "OperatorReadsAndEdits", "Effect": "Allow", "Principal": {"AWS": operator_arn},
        "Action": ["lex:DescribeBotAlias", "lex:UpdateBotAlias"], "Resource": alias_arn}]}
    for attempt in range(10):  # the new role is not yet a principal Lex accepts
        try:
            lex.create_resource_policy(resourceArn=alias_arn, policy=json.dumps(grant))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lex.delete_resource_policy(resourceArn=alias_arn),
                             "ResourceNotFoundException"))

    seen = _once_allowed(describe)
    assert (seen["botAliasId"], seen["botAliasName"]) == (alias_id, alias_name), (
        f"the granted session described alias {seen.get('botAliasId')!r} "
        f"named {seen.get('botAliasName')!r}")

    _once_allowed(lambda: update(alias_id, alias_name))
    _poll(ctx, lambda: _alias_state(lex, bot_id, alias_id) == "Available", "alias Available again")
    owner_view = owner_description(alias_id)
    assert owner_view == edited, (
        f"after the session's update the owner reads description {owner_view!r}")

    sib_read = _denial(lambda: as_operator.describe_bot_alias(botId=bot_id, botAliasId=sibling_id))
    assert sib_read == refused("DescribeBotAlias", sibling_arn), (
        f"DescribeBotAlias on the alias the policy does not name answered {sib_read!r}")
    sib_update = _denial(lambda: update(sibling_id, "untouched"))
    assert sib_update == refused("UpdateBotAlias", sibling_arn), (
        f"UpdateBotAlias on the alias the policy does not name answered {sib_update!r}")
    sib_kept = owner_description(sibling_id)
    assert sib_kept == original, (
        f"after the refused update the other alias has description {sib_kept!r}")

    delete = _denial(lambda: as_operator.delete_bot_alias(botId=bot_id, botAliasId=alias_id))
    assert delete == refused("DeleteBotAlias"), (
        f"DeleteBotAlias, which the alias policy leaves out, answered {delete!r}")
    still = _alias_state(lex, bot_id, alias_id)
    assert still == "Available", f"after the refused delete the alias is {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
