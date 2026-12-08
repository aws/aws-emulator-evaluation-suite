"""describe-resource-policy-after-delete-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-resource-policy-after-delete-rejected"
GROUP = "resource-policy"
SERVICES = ["lexv2-models"]

_ASSUME_BY_LEX = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _poll(read, settled, what, budget_s=150.0):
    """Read until ``settled(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _gone(read, not_found, budget_s=50.0):
    """Poll ``read`` until it raises ``not_found``; raise if the resource is still there."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable {budget_s}s after its delete")
        time.sleep(2)


def _bot_role(ctx) -> str:
    """An IAM role only Lex V2 may assume, owned and removed by this check."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-lexpol-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_LEX),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    assert arn.endswith(f":role/{role}"), f"CreateRole returned an ARN of unexpected shape {arn!r}"
    return arn


def _drop_bot(lex, bot_id) -> None:
    """Delete the bot and wait until DescribeBot no longer finds it, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(lambda: lex.describe_bot(botId=bot_id), "ResourceNotFoundException")


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _masked(message, masks):
    """``message`` with each run-specific ``(value, placeholder)`` replaced, in order."""
    for value, placeholder in masks:
        message = message.replace(value, placeholder)
    return message


def _drop_policy(lex, arn) -> None:
    """Remove the bot's resource policy; only its not-found code means none is attached."""
    try:
        lex.delete_resource_policy(resourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bot's resource policy reads back with its revision; a delete naming a stale revision is
    refused and keeps it, and once deleted DescribeResourcePolicy and a second delete are not-found.
    """
    lex = ctx.client("lexv2-models")
    role_arn = _bot_role(ctx)
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexpol-bot-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert len(bot_id) == 10 and bot_id.isalnum(), f"CreateBot returned botId {bot_id!r}"
    bot = _poll(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] != "Creating",
                "the bot")
    assert bot["botStatus"] == "Available", f"bot settled at {bot['botStatus']!r}"

    partition = role_arn.split(":")[1]
    bot_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountDescribes",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "lex:DescribeBot",
            "Resource": bot_arn,
        }],
    }

    created = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps(document))
    ctx.on_cleanup(lambda: _drop_policy(lex, bot_arn))
    revision = created["revisionId"]
    assert revision.isdigit(), f"CreateResourcePolicy returned revisionId {revision!r}"
    assert created["resourceArn"] == bot_arn, "CreateResourcePolicy echoed another resource ARN"

    held = lex.describe_resource_policy(resourceArn=bot_arn)
    assert held["revisionId"] == revision, (
        f"DescribeResourcePolicy revision {held['revisionId']!r}, create returned {revision!r}"
    )
    assert json.loads(held["policy"]) == document, f"stored policy differs: {held['policy']!r}"

    stale = str(int(revision) + 1)
    code, message = _refusal(
        lambda: lex.delete_resource_policy(resourceArn=bot_arn, expectedRevisionId=stale)
    )
    template = _masked(message, [(bot_arn, "<bot-arn>"), (f" {stale} ", " <revision> ")])
    assert (code, template) == (
        "PreconditionFailedException",
        "The request failed because the expectedRevisionId <revision> in the request for a policy "
        "of resource <bot-arn> doesn't match the current revisionId. Remove the "
        "expectedRevisionId field, or use the DescribeResourcePolicy operation to retrieve the "
        "latest revisionId and try again.",
    ), f"a delete naming revision {stale} answered {code!r}: {message!r}"
    kept = lex.describe_resource_policy(resourceArn=bot_arn)
    assert (kept["revisionId"], json.loads(kept["policy"])) == (revision, document), (
        f"the refused delete changed the policy: revision {kept['revisionId']!r}"
    )

    lex.delete_resource_policy(resourceArn=bot_arn, expectedRevisionId=revision)

    for what, call in (
        ("DescribeResourcePolicy after the delete",
         lambda: lex.describe_resource_policy(resourceArn=bot_arn)),
        ("a second DeleteResourcePolicy", lambda: lex.delete_resource_policy(resourceArn=bot_arn)),
    ):
        code, message = _refusal(call)
        assert (code, _masked(message, [(bot_arn, "<bot-arn>")])) == (
            "ResourceNotFoundException",
            "There is no policy for resourceArn <bot-arn>. "
            "Create a resource-based policy and try your request again.",
        ), f"{what} answered {code!r}: {message!r}"

    renewed = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps(document))
    assert renewed["revisionId"].isdigit(), f"re-create returned revisionId {renewed['revisionId']!r}"
    back = lex.describe_resource_policy(resourceArn=bot_arn)
    assert json.loads(back["policy"]) == document, f"re-created policy reads {back['policy']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
