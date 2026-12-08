"""tag-resource-merges-and-replaces-bot-tags."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-merges-and-replaces-bot-tags"
GROUP = "tagging"
SERVICES = ["lexv2-models"]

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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource adds fresh keys beside a bot's create-time tags and replaces the value of a key
    it repeats; ListTagsForResource serves the merged map and UntagResource drops only what it names.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-lextag-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real lex tag merge", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-tagbot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK, "owner": "inventory"},
    )["botId"]
    ctx.on_cleanup(lambda: _remove_bot(ctx, lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 upper alphanumerics"
    state = _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s != "Creating", "the bot leaving Creating", _budget(ctx, 120.0))
    assert state == "Available", f"the new bot settled at {state!r}, expected 'Available'"

    bot_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"

    def _tags() -> dict:
        return lex.list_tags_for_resource(resourceARN=bot_arn).get("tags", {})

    created = {"sim2real": CHECK, "owner": "inventory"}
    seen = _settle(_tags, lambda t: t == created, "the create-time tags listing",
                   _budget(ctx, 60.0))
    assert seen == created, f"ListTagsForResource after CreateBot served {seen!r}"

    lex.tag_resource(resourceARN=bot_arn, tags={"tier": "gold", "region-scope": "local"})
    merged = {**created, "tier": "gold", "region-scope": "local"}
    seen = _settle(_tags, lambda t: t == merged, "the added keys listing", _budget(ctx, 60.0))
    assert seen == merged, f"after TagResource with two fresh keys the bot lists {seen!r}"

    lex.tag_resource(resourceARN=bot_arn, tags={"owner": "shipping"})
    replaced = {**merged, "owner": "shipping"}
    seen = _settle(_tags, lambda t: t == replaced, "the repeated key's new value",
                   _budget(ctx, 60.0))
    assert seen == replaced, f"after re-tagging 'owner' the bot lists {seen!r}"

    lex.untag_resource(resourceARN=bot_arn, tagKeys=["tier"])
    trimmed = {k: v for k, v in replaced.items() if k != "tier"}
    seen = _settle(_tags, lambda t: t == trimmed, "the untagged key leaving", _budget(ctx, 60.0))
    assert seen == trimmed, f"after UntagResource of 'tier' the bot lists {seen!r}"

    described = lex.describe_bot(botId=bot_id)
    assert described["botStatus"] == "Available", (
        f"tag edits moved the bot to {described['botStatus']!r}, expected it to stay 'Available'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
