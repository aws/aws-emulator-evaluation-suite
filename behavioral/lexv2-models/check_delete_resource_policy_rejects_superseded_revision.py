"""delete-resource-policy-rejects-superseded-revision."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-rejects-superseded-revision"
GROUP = "resource-policy"
SERVICES = ["lexv2-models"]

_TRUSTS_LEX = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_ID_SHAPE = re.compile(r"^[0-9a-zA-Z]{10}$")
_REV_SHAPE = re.compile(r"^[0-9]{1,5}$")
_STALE_HEAD = "The request failed because the expectedRevisionId "
_STALE_TAIL = (
    " doesn't match the current revisionId. Remove the expectedRevisionId field, or use the"
    " DescribeResourcePolicy operation to retrieve the latest revisionId and try again."
)
_ABSENT_HEAD = "There is no policy for resourceArn "
_ABSENT_TAIL = ". Create a resource-based policy and try your request again."


def _refused(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; it must not succeed."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {out!r}")


def _undo(fn, not_found: str):
    """Teardown that re-raises everything but the resource's own ``not_found`` code."""

    def _call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise

    return _call


def _make_role(ctx) -> str:
    """Role for the bot; no permissions are attached and it is deleted after the bot."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-lexrev-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUSTS_LEX),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return role_arn


def _bot_gone(ctx, lex, bot_id: str) -> None:
    """DeleteBot and wait for DescribeBot's not-found, bounded."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 10))
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the bot did not disappear after DeleteBot")
        time.sleep(2)


def _bot(ctx, lex, role_arn: str) -> str:
    """Create a bot and poll until it is Available."""
    label = ctx.unique_name("sim2real-lexrev-")
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=label,
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=60,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda b=bot_id: _bot_gone(ctx, lex, b))
    stop = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 60))
    while True:
        state = lex.describe_bot(botId=bot_id)["botStatus"]
        if state == "Available":
            return bot_id
        assert state == "Creating", f"bot reached {state!r}, expected 'Available'"
        assert time.monotonic() < stop, "the bot never became 'Available'"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy naming a revision a later edit superseded is refused and the policy
    stays intact; the same delete naming the current revision removes it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteResourcePolicy.html
    """
    lex = ctx.client("lexv2-models")
    bot_id = _bot(ctx, lex, _make_role(ctx))
    assert _ID_SHAPE.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 alphanumerics"
    arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    account_root = f"arn:aws:iam::{ctx.account}:root"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RootDescribesBot",
                "Effect": "Allow",
                "Principal": {"AWS": account_root},
                "Action": "lex:DescribeBot",
                "Resource": arn,
            }
        ],
    }

    old_rev = lex.create_resource_policy(resourceArn=arn, policy=json.dumps(policy))["revisionId"]
    ctx.on_cleanup(_undo(
        lambda a=arn: lex.delete_resource_policy(resourceArn=a), "ResourceNotFoundException"
    ))
    new_rev = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="RootListsVersions", effect="Allow",
        principal=[{"arn": account_root}], action=["lex:ListBotVersions"],
        expectedRevisionId=old_rev,
    )["revisionId"]
    assert _REV_SHAPE.match(old_rev), f"CreateResourcePolicy returned revisionId {old_rev!r}"
    assert _REV_SHAPE.match(new_rev), f"the added statement returned revisionId {new_rev!r}"
    assert new_rev != old_rev, f"adding a statement kept revision {old_rev!r}"

    code, message = _refused(
        lambda: lex.delete_resource_policy(resourceArn=arn, expectedRevisionId=old_rev)
    )
    assert code == "PreconditionFailedException", (
        f"the superseded-revision delete answered code {code!r}"
    )
    assert message.startswith(_STALE_HEAD) and message.endswith(_STALE_TAIL), (
        f"the superseded-revision delete answered the message {message!r}"
    )
    assert bot_id in message, "the superseded-revision refusal does not name the bot"

    kept = lex.describe_resource_policy(resourceArn=arn)
    assert kept["revisionId"] == new_rev, (
        f"after the refused delete the revision is {kept['revisionId']!r}, expected {new_rev!r}"
    )
    held = {s["Sid"]: s for s in json.loads(kept["policy"])["Statement"]}
    want = {
        "RootDescribesBot": policy["Statement"][0],
        "RootListsVersions": {
            "Sid": "RootListsVersions",
            "Effect": "Allow",
            "Principal": {"AWS": account_root},
            "Action": "lex:ListBotVersions",
            "Resource": arn,
        },
    }
    assert held == want, f"after the refused delete the policy holds {held!r}, expected {want!r}"

    lex.delete_resource_policy(resourceArn=arn, expectedRevisionId=new_rev)
    code, message = _refused(lambda: lex.describe_resource_policy(resourceArn=arn))
    assert code == "ResourceNotFoundException", (
        f"after the current-revision delete the read answered code {code!r}"
    )
    assert message.startswith(_ABSENT_HEAD) and message.endswith(_ABSENT_TAIL), (
        f"after the current-revision delete the read answered the message {message!r}"
    )
    assert bot_id in message, "the not-found message after the delete does not name the bot"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
