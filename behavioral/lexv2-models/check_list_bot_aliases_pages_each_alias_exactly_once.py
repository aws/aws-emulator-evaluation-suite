"""list-bot-aliases-pages-each-alias-exactly-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-bot-aliases-pages-each-alias-exactly-once"
GROUP = "bot-alias-paging"
SERVICES = ["lexv2-models"]

_BOT_ID = re.compile(r"[0-9a-zA-Z]{10}")
_TEST_ALIAS = "TSTALIASID"
_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_SPEECH = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}],
}


def _until(read, ready, what, budget_s=120.0):
    """Re-read until ``ready(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not ready(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _service_role(ctx, iam) -> str:
    """A role Lex may assume, holding only speech synthesis."""
    name = ctx.unique_name("sim2real-lexal-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="speech", PolicyDocument=json.dumps(_SPEECH))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="speech"))
    return arn


def _bot_status(lex, bot_id):
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_bot(lex, bot_id) -> None:
    """Delete the bot and wait until it is gone, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _bot_status(lex, bot_id), lambda s: s is None, "the bot deletion", 90.0)


def _remove_alias(lex, bot_id, alias_id) -> None:
    try:
        lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException",
                                                   "PreconditionFailedException"):
            raise


def _alias_status(lex, bot_id, alias_id):
    try:
        return lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _walk(lex, bot_id):
    """Every page ListBotAliases serves at maxResults=1, following nextToken to its end."""
    pages = []
    token = None
    for _ in range(20):
        kwargs = {"botId": bot_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        answer = lex.list_bot_aliases(**kwargs)
        assert answer["botId"] == bot_id, f"a page names botId {answer['botId']!r}"
        pages.append([a["botAliasId"] for a in answer["botAliasSummaries"]])
        token = answer.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListBotAliases still issued a nextToken after 20 pages: {pages!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBotAliases at maxResults=1 serves one alias per page and follows nextToken to a last
    page without one, listing the test alias and every created alias exactly once, then a deleted one no more.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role_arn = _service_role(ctx, iam)
    bot_id = None
    for attempt in range(8):
        # A just-created role can be refused until IAM has propagated it.
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-albot-"),
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=120,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    assert isinstance(bot_id, str) and _BOT_ID.fullmatch(bot_id), f"CreateBot returned {bot_id!r}"
    ctx.on_cleanup(lambda: _remove_bot(lex, bot_id))
    status = _until(lambda: _bot_status(lex, bot_id), lambda s: s != "Creating", "the bot to settle")
    assert status == "Available", f"the bot settled at {status!r}"

    created = []
    for _ in range(3):
        answer = lex.create_bot_alias(
            botId=bot_id,
            botAliasName=ctx.unique_name("sim2real-alias-"),
            tags={"sim2real": CHECK},
        )
        alias_id = answer["botAliasId"]
        assert isinstance(alias_id, str) and _BOT_ID.fullmatch(alias_id) and alias_id != _TEST_ALIAS, (
            f"CreateBotAlias returned botAliasId {alias_id!r}"
        )
        ctx.on_cleanup(lambda a=alias_id: _remove_alias(lex, bot_id, a))
        created.append(alias_id)
    for alias_id in created:
        settled = _until(lambda a=alias_id: _alias_status(lex, bot_id, a),
                         lambda s: s != "Creating", "the alias to settle")
        assert settled == "Available", f"an alias settled at {settled!r}"

    expected = sorted(created + [_TEST_ALIAS])
    pages = _until(lambda: _walk(lex, bot_id),
                   lambda p: sorted(i for page in p for i in page) == expected,
                   "every alias to be listed")
    assert all(len(page) == 1 for page in pages), (
        f"maxResults=1 served pages of sizes {[len(p) for p in pages]!r}"
    )
    listed = [i for page in pages for i in page]
    assert len(listed) == len(set(listed)) == 4, f"the walk listed {listed!r}, repeating or losing one"

    gone = created[0]
    lex.delete_bot_alias(botId=bot_id, botAliasId=gone)
    _until(lambda: _alias_status(lex, bot_id, gone), lambda s: s is None, "the alias deletion")
    after = _until(lambda: _walk(lex, bot_id),
                   lambda p: gone not in [i for page in p for i in page],
                   "the deleted alias to leave the listing")
    remaining = sorted(i for page in after for i in page)
    assert remaining == sorted(created[1:] + [_TEST_ALIAS]), (
        f"after one delete the walk listed {remaining!r}"
    )
    assert len(after) == 3, f"three aliases were served over {len(after)} pages"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
