"""delete-bot-non-numeric-bot-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bot-non-numeric-bot-id-rejected"
GROUP = "bots"
SERVICES = ["wickr"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, status, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _gone(wickr, network_id: str, bot_id: str, ctx):
    """Poll GetBot until it is refused, bounded; return that refusal or the last bot read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    while True:
        try:
            seen = wickr.get_bot(networkId=network_id, botId=bot_id)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
        if time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteBot refuses a botId holding a letter with 400 BadRequestError and the bot stays;
    the same bot's all-digit id then deletes it, and GetBot and a second DeleteBot answer 404
    Bot not found.
    """
    # Wickr's admin API is served only from us-east-1.
    wickr = ctx.client("wickr", region="us-east-1")

    created = wickr.create_network(
        networkName=ctx.unique_name("sim2real-wkd")[:20],
        accessLevel="STANDARD",
        tags={"sim2real": CHECK},
    )
    network_id = created["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id),
                             "ResourceNotFoundError"))
    assert re.fullmatch(r"[0-9]{8}", network_id), f"networkId is not 8 digits: {network_id!r}"

    groups = wickr.list_security_groups(networkId=network_id)["securityGroups"]
    default_ids = [g["id"] for g in groups if g.get("isDefault")]
    assert len(default_ids) == 1, f"expected one default security group, got {groups!r}"

    handle = ctx.unique_name("sim2realdel").lower().replace("-", "")[:22] + "bot"
    bot = wickr.create_bot(
        networkId=network_id,
        username=handle,
        displayName="digits only bot",
        groupId=default_ids[0],
        challenge="Dig1ts-Only-Ch4llenge!",
    )
    bot_id = bot["botId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_bot(networkId=network_id, botId=bot_id),
                             "404", "ResourceNotFoundError"))
    assert re.fullmatch(r"[0-9]{1,10}", bot_id), (
        f"CreateBot returned a botId that is not 1 to 10 digits: {bot_id!r}"
    )

    # Same length as the real id, so only the character class breaks the pattern.
    lettered = bot_id[:-1] + "a"
    code, status, message = _refusal(
        lambda: wickr.delete_bot(networkId=network_id, botId=lettered)
    )
    assert (code, status) == ("BadRequestError", 400), (
        f"DeleteBot with botId {lettered!r} answered {code!r}/{status!r}, expected BadRequestError/400"
    )
    assert message == "Invalid botId", f"refusal message was {message!r}"

    still = wickr.get_bot(networkId=network_id, botId=bot_id)
    assert still["botId"] == bot_id and still["username"] == handle, (
        f"after the refused delete GetBot returned {still!r}, expected the bot unchanged"
    )

    deleted = wickr.delete_bot(networkId=network_id, botId=bot_id)
    assert deleted["message"] == "success", f"DeleteBot on the digit id answered {deleted!r}"

    after = _gone(wickr, network_id, bot_id, ctx)
    assert isinstance(after, tuple), f"GetBot still returned the deleted bot: {after!r}"
    assert after == ("404", 404, "Bot not found"), (
        f"GetBot after the delete answered {after!r}, expected ('404', 404, 'Bot not found')"
    )

    again = _refusal(lambda: wickr.delete_bot(networkId=network_id, botId=bot_id))
    assert again == ("404", 404, "Bot not found"), (
        f"DeleteBot on the deleted id answered {again!r}, expected ('404', 404, 'Bot not found')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
