"""create-bot-rejects-a-name-already-taken."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-bot-rejects-a-name-already-taken'
GROUP = 'bot-naming'
SERVICES = ['lexv2-models']

_TRUST_LEX = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_EXPECTED_CODE = "PreconditionFailedException"
_BOT_ID = re.compile(r"[0-9A-Z]{10}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """The (code, message) ``call`` is refused with; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _settle(read, ok, label: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _state(lex, bot_id: str) -> str:
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "<gone>"
        raise


def _drop_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot once it is past Creating and wait until it is gone, so its role outlives it."""
    state = _settle(lambda: _state(lex, bot_id), lambda s: s != "Creating",
                    f"bot {bot_id} leaving Creating", budget_s)
    if state == "<gone>":
        return
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _settle(lambda: _state(lex, bot_id), lambda s: s == "<gone>", f"deletion of {bot_id}", budget_s)


def _ids_named(lex, name: str) -> list[str]:
    """Every bot id ListBots serves under exactly ``name``, across pages."""
    found, token = [], None
    while True:
        page = lex.list_bots(filters=[{"name": "BotName", "values": [name], "operator": "EQ"}],
                             **({"nextToken": token} if token else {}))
        found.extend(b["botId"] for b in page["botSummaries"])
        token = page.get("nextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBot refuses a bot name another bot in the account already holds with PreconditionFailedException,
    creates nothing under it, and the same request succeeds once the holder is deleted.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_CreateBot.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    left = ctx.time_left()
    wait_s = 150.0 if left is None else max(30.0, min(150.0, left / 5))

    role = ctx.unique_name("sim2real-lexdup-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST_LEX,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    taken = ctx.unique_name("sim2real-lexdup-")
    request = {
        "botName": taken, "roleArn": role_arn, "dataPrivacy": {"childDirected": False},
        "idleSessionTTLInSeconds": 600, "botTags": {"sim2real": CHECK},
    }
    holder = None
    for attempt in range(8):  # a role IAM just created can be refused for a few seconds
        try:
            holder = lex.create_bot(**request)["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda b=holder: _drop_bot(lex, b, wait_s))
    assert _BOT_ID.fullmatch(holder), f"CreateBot minted a holder bot id of unexpected shape ({len(holder)} chars)"
    settled = _settle(lambda: _state(lex, holder), lambda s: s != "Creating", "the first bot", wait_s)
    assert settled == "Available", f"the first bot settled at {settled!r}"

    got = _refusal(lambda: lex.create_bot(**request))
    assert got == (_EXPECTED_CODE, f"Bot with name {taken} already exists. Use another name."), (
        f"a second CreateBot under a taken name answered {got!r}"
    )
    listed = _settle(lambda: _ids_named(lex, taken), lambda ids: bool(ids), "ListBots by name", wait_s)
    assert listed == [holder], (
        f"ListBots serves {len(listed)} bot(s) named like the taken name; expected only the holder"
    )

    neighbour = ctx.unique_name("sim2real-lexdup-other-")
    other = lex.create_bot(**{**request, "botName": neighbour})["botId"]
    ctx.on_cleanup(lambda b=other: _drop_bot(lex, b, wait_s))
    assert _BOT_ID.fullmatch(other), f"CreateBot minted a other bot id of unexpected shape ({len(other)} chars)"
    assert other != holder, "a bot under a fresh name reused the holder's id"
    other_state = _settle(lambda: _state(lex, other), lambda s: s != "Creating", "the neighbour bot", wait_s)
    assert other_state == "Available", f"the bot under a fresh name settled at {other_state!r}"

    _drop_bot(lex, holder, wait_s)
    reborn = lex.create_bot(**request)["botId"]
    ctx.on_cleanup(lambda b=reborn: _drop_bot(lex, b, wait_s))
    assert _BOT_ID.fullmatch(reborn), f"CreateBot minted a reborn bot id of unexpected shape ({len(reborn)} chars)"
    assert reborn != holder, "the recreated bot carries the deleted bot's id"
    after = _settle(lambda: _ids_named(lex, taken), lambda ids: ids == [reborn],
                    "ListBots serving only the recreated bot", wait_s)
    assert after == [reborn], f"ListBots serves {len(after)} bot(s) under the freed name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
