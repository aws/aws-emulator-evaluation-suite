"""deleted-bot-describe-and-update-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-bot-describe-and-update-rejected'
GROUP = 'bot-lifecycle'
SERVICES = ['lexv2-models']

_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _bot_state(lex, bot_id: str) -> str:
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "gone"
        raise


def _remove_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    if _bot_state(lex, bot_id) == "gone":
        return
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _wait(lambda: _bot_state(lex, bot_id), lambda s: s == "gone", "bot deletion", budget_s)


def _create_bot(lex, **request):
    """CreateBot, retried while IAM has not yet made the new role visible to Lex."""
    for attempt in range(8):
        try:
            return lex.create_bot(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _listed_ids(lex, name: str) -> list[str]:
    ids, token = [], None
    filters = [{"name": "BotName", "values": [name], "operator": "EQ"}]
    while True:
        page = lex.list_bots(filters=filters, **({"nextToken": token} if token else {}))
        ids.extend(s["botId"] for s in page["botSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    return sorted(ids)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteBot finishes, DescribeBot and UpdateBot refuse the bot id as not found and ListBots
    no longer lists it, while a sibling bot is untouched and the name is free for a new bot.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteBot.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    left = ctx.time_left()
    budget = 180.0 if left is None else max(60.0, min(180.0, left / 4))

    role = ctx.unique_name("sim2real-behav-lexdel-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    common = {"roleArn": role_arn, "dataPrivacy": {"childDirected": False},
              "idleSessionTTLInSeconds": 300, "botTags": {"sim2real": CHECK}}
    doomed_name = ctx.unique_name("sim2real-behav-lexdel-")
    sibling_name = ctx.unique_name("sim2real-behav-lexsib-")
    doomed = _create_bot(lex, botName=doomed_name, **common)["botId"]
    assert _ID.fullmatch(doomed), f"CreateBot returned a bot id of {len(doomed)} chars"
    ctx.on_cleanup(lambda b=doomed: _remove_bot(lex, b, budget))
    sibling = _create_bot(lex, botName=sibling_name, **common)["botId"]
    assert _ID.fullmatch(sibling), f"CreateBot returned a bot id of {len(sibling)} chars"
    ctx.on_cleanup(lambda b=sibling: _remove_bot(lex, b, budget))
    for bot_id in (doomed, sibling):
        _wait(lambda b=bot_id: _bot_state(lex, b), lambda s: s == "Available", "a new bot", budget)

    update_args = {"botId": doomed, "botName": doomed_name,
                   **{k: v for k, v in common.items() if k != "botTags"}}
    live = lex.update_bot(**update_args)
    assert (live["botId"], live["botName"]) == (doomed, doomed_name), (
        "UpdateBot on the live bot answered for a different bot"
    )
    _wait(lambda: _bot_state(lex, doomed), lambda s: s == "Available", "the updated bot", budget)
    present = _wait(lambda: _listed_ids(lex, doomed_name), lambda ids: doomed in ids,
                    "ListBots before the delete", budget)
    assert present == [doomed], f"ListBots filtered by the live bot's name served {len(present)} bot(s)"

    deleting = lex.delete_bot(botId=doomed)
    assert deleting["botId"] == doomed, "DeleteBot answered for a different bot id"
    assert deleting["botStatus"] == "Deleting", f"DeleteBot answered status {deleting['botStatus']!r}"

    _wait(lambda: _bot_state(lex, doomed), lambda s: s == "gone", "bot deletion", budget)
    described = _refusal(lambda: lex.describe_bot(botId=doomed))
    assert described == ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist"), (
        f"DescribeBot on the deleted bot gave {described!r}"
    )
    updated = _refusal(lambda: lex.update_bot(**update_args))
    assert updated == ("PreconditionFailedException", "Failed to retrieve resource since it does not exist"), (
        f"UpdateBot on the deleted bot gave {updated!r}"
    )

    listed = _wait(lambda: _listed_ids(lex, doomed_name), lambda ids: doomed not in ids,
                   "ListBots after the delete", budget)
    assert listed == [], f"ListBots still serves {len(listed)} bot(s) under the deleted name"
    kept = lex.describe_bot(botId=sibling)
    assert (kept["botName"], kept["botStatus"]) == (sibling_name, "Available"), (
        f"the sibling bot now describes as status {kept['botStatus']!r}"
    )

    reborn = _create_bot(lex, botName=doomed_name, **common)["botId"]
    assert _ID.fullmatch(reborn), f"CreateBot returned a bot id of {len(reborn)} chars"
    ctx.on_cleanup(lambda b=reborn: _remove_bot(lex, b, budget))
    assert reborn != doomed, "the bot recreated under the freed name reused the deleted bot's id"
    _wait(lambda: _bot_state(lex, reborn), lambda s: s == "Available", "the recreated bot", budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
