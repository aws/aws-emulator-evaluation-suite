"""create-app-instance-bot-name-over-256-chars-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-app-instance-bot-name-over-256-chars-rejected"
GROUP = "request-validation"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only from a few Regions, us-east-1 among them; the
# Region the check runs in has no endpoint for it.
_SERVICE_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` a refused call carries; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the request was accepted: {accepted!r}")


def _bot_names(chime, instance_arn: str, deadline: float) -> list[str]:
    """Names of every bot under ``instance_arn``, all pages."""
    names: list[str] = []
    token = None
    while True:
        kwargs = {"AppInstanceArn": instance_arn, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = chime.list_app_instance_bots(**kwargs)
        names.extend(b.get("Name", "") for b in page["AppInstanceBots"])
        token = page.get("NextToken")
        if not token:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("ListAppInstanceBots was still paging at the deadline")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAppInstanceBot keeps a 256-character Name as sent and refuses a 257-character one with
    ValidationException; the AppInstance then holds the accepted bot alone.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_CreateAppInstanceBot.html
    """
    chime = ctx.client("chime-sdk-identity", region=_SERVICE_REGION)
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 60.0)

    instance_arn = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-botname-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=instance_arn: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))

    # A Lex V2 alias ARN of the documented form; the bot is only configured, never messaged.
    lex = {
        "Lex": {
            "LexBotAliasArn": f"arn:aws:lex:{_SERVICE_REGION}:{ctx.account}:bot-alias/BOTNAME256/ALIASNM256",
            "LocaleId": "en_US",
            "RespondsTo": "STANDARD_MESSAGES",
        }
    }
    marker = ctx.unique_name("bot-")
    longest = (marker + "x" * 256)[:256]
    too_long = (marker + "y" * 257)[:257]

    bot_arn = chime.create_app_instance_bot(
        AppInstanceArn=instance_arn,
        Name=longest,
        Configuration=lex,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceBotArn"]
    ctx.on_cleanup(_teardown(lambda b=bot_arn: chime.delete_app_instance_bot(AppInstanceBotArn=b),
                             "NotFoundException"))
    assert bot_arn.startswith(instance_arn + "/bot/"), (
        f"the bot ARN does not sit under its AppInstance: {bot_arn!r}"
    )

    described = chime.describe_app_instance_bot(AppInstanceBotArn=bot_arn)["AppInstanceBot"]
    assert described.get("Name") == longest, (
        f"a 256-character bot Name came back as {len(described.get('Name') or '')} characters"
    )

    code, message = _refused(lambda: chime.create_app_instance_bot(
        AppInstanceArn=instance_arn,
        Name=too_long,
        Configuration=lex,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"a 257-character bot Name was refused with {code!r}: {message!r}"

    while True:
        names = _bot_names(chime, instance_arn, deadline)
        if longest in names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted bot never listed; listed {len(names)} bot(s)")
        time.sleep(2)
    assert names == [longest], (
        f"the AppInstance lists {len(names)} bot(s) of name lengths "
        f"{sorted(len(n) for n in names)!r}, expected only the 256-character one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
