"""delete-resource-policy-statement-keeps-the-other-statement."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-statement-keeps-the-other-statement"
GROUP = "bot-resource-policy"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"[0-9a-zA-Z]{10}")
_REVISION = re.compile(r"[0-9]{1,5}")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}],
}


def _poll(read, ok, what, budget_s=120.0):
    """``read()`` until ``ok`` accepts it, at most ``budget_s``; a timeout raises with the last value."""
    stop = time.monotonic() + budget_s
    seen = read()
    while not ok(seen):
        if time.monotonic() > stop:
            raise AssertionError(f"waited {budget_s}s for {what}; last saw {seen!r}")
        time.sleep(2)
        seen = read()
    return seen


def _status(lex, bot_id):
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_bot(lex, bot_id) -> None:
    """DeleteBot, then wait for not-found so the role is deleted only after the bot."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _status(lex, bot_id), lambda s: s is None, "the bot to be deleted", 90.0)


def _drop_policy(lex, arn) -> None:
    try:
        lex.delete_resource_policy(resourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _own_bot(ctx, lex, iam) -> str:
    """A fresh bot whose role is this check's own; returns the bot id once it is Available."""
    role = ctx.unique_name("sim2real-lexpol-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    iam.put_role_policy(RoleName=role, PolicyName="polly", PolicyDocument=json.dumps(_ROLE_POLICY))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="polly"))
    bot_id = None
    for attempt in range(8):
        # IAM may not yet show the new role to Lex.
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-polbot-"),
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
    assert isinstance(bot_id, str) and _ID.fullmatch(bot_id), f"CreateBot answered {bot_id!r}"
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    settled = _poll(lambda: _status(lex, bot_id), lambda s: s != "Creating", "the bot to settle")
    assert settled == "Available", f"the bot settled at {settled!r}"
    return bot_id


def _statements(lex, arn):
    """(statements, revision) of the policy DescribeResourcePolicy serves."""
    answer = lex.describe_resource_policy(resourceArn=arn)
    return json.loads(answer["policy"])["Statement"], answer["revisionId"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicyStatement at the current revision removes only the named statement:
    the policy then serves the other statement alone, its effect, principal and action intact,
    at a revision it has not held before.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bot_id = _own_bot(ctx, lex, iam)
    arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    principal = [{"arn": f"arn:{partition}:iam::{ctx.account}:root"}]

    first = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="KeepDescribe", effect="Allow",
        principal=principal, action=["lex:DescribeBot"],
    )
    ctx.on_cleanup(lambda: _drop_policy(lex, arn))
    assert _REVISION.fullmatch(first["revisionId"]), f"first revisionId {first['revisionId']!r}"
    second = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="DropList", effect="Allow",
        principal=principal, action=["lex:ListBotLocales"],
        expectedRevisionId=first["revisionId"],
    )
    assert _REVISION.fullmatch(second["revisionId"]), f"second revisionId {second['revisionId']!r}"
    assert second["revisionId"] != first["revisionId"], (
        f"adding a statement kept revision {second['revisionId']!r}"
    )
    statements, revision = _statements(lex, arn)
    sids = sorted(s["Sid"] for s in statements)
    assert (sids, revision) == (["DropList", "KeepDescribe"], second["revisionId"]), (
        f"before the delete the policy served {sids!r} at {revision!r}"
    )

    lex.delete_resource_policy_statement(
        resourceArn=arn, statementId="DropList", expectedRevisionId=second["revisionId"],
    )

    statements, revision = _statements(lex, arn)
    kept = {
        "Sid": "KeepDescribe",
        "Effect": "Allow",
        "Principal": {"AWS": principal[0]["arn"]},
        "Action": "lex:DescribeBot",
        "Resource": arn,
    }
    assert statements == [kept], (
        f"after deleting one statement the policy served {len(statements)} statement(s) with sids "
        f"{[s.get('Sid') for s in statements]!r}, effects {[s.get('Effect') for s in statements]!r} "
        f"and actions {[s.get('Action') for s in statements]!r}; own-account principal "
        f"{[s.get('Principal') == kept['Principal'] for s in statements]!r}, own-bot resource "
        f"{[s.get('Resource') == arn for s in statements]!r}"
    )
    assert _REVISION.fullmatch(revision), f"after the delete the policy is at revision {revision!r}"
    assert revision not in (first["revisionId"], second["revisionId"]), (
        f"the delete left the policy at an earlier revision {revision!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
