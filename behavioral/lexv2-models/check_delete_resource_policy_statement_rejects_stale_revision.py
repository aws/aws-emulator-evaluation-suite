"""delete-resource-policy-statement-rejects-stale-revision."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-statement-rejects-stale-revision"
GROUP = "bot-resource-policy"
SERVICES = ["lexv2-models"]

_BOT = re.compile(r"[0-9a-zA-Z]{10}")
_REV = re.compile(r"[0-9]{1,5}")
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_INLINE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}],
}


def _wait_for(read, done, label, budget_s=120.0):
    """Repeat ``read`` until ``done`` holds or ``budget_s`` passes, which raises."""
    limit = time.monotonic() + budget_s
    current = read()
    while not done(current):
        if time.monotonic() > limit:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last {current!r}")
        time.sleep(2)
        current = read()
    return current


def _refused(call):
    """(code, message) of the error ``call`` raises; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a delete at a stale revision was accepted: {answer!r}")


def _bot_state(lex, bot_id):
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_bot(lex, bot_id) -> None:
    """Delete the bot and hold until it reads not-found, ahead of its role's deletion."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _bot_state(lex, bot_id), lambda s: s is None, "bot deletion", 90.0)


def _delete_policy(lex, arn) -> None:
    try:
        lex.delete_resource_policy(resourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _policy(lex, arn):
    """The statement ids and revision DescribeResourcePolicy serves for ``arn``."""
    got = lex.describe_resource_policy(resourceArn=arn)
    return sorted(s["Sid"] for s in json.loads(got["policy"])["Statement"]), got["revisionId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicyStatement naming a revision the policy has moved past is refused with
    PreconditionFailedException and removes nothing; the same delete at the current revision succeeds.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-lexrev-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    iam.put_role_policy(RoleName=role, PolicyName="tts", PolicyDocument=json.dumps(_INLINE))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="tts"))

    bot_id = None
    for attempt in range(8):
        # Lex can refuse a role IAM has not yet propagated.
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-revbot-"),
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
    assert isinstance(bot_id, str) and _BOT.fullmatch(bot_id), f"CreateBot answered {bot_id!r}"
    ctx.on_cleanup(lambda: _delete_bot(lex, bot_id))
    state = _wait_for(lambda: _bot_state(lex, bot_id), lambda s: s != "Creating", "bot creation")
    assert state == "Available", f"the bot settled at {state!r}"

    arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    who = [{"arn": f"arn:{partition}:iam::{ctx.account}:root"}]
    older = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="ReadBot", effect="Allow",
        principal=who, action=["lex:DescribeBot"],
    )["revisionId"]
    ctx.on_cleanup(lambda: _delete_policy(lex, arn))
    assert _REV.fullmatch(older), f"the first statement returned revision {older!r}"
    current = lex.create_resource_policy_statement(
        resourceArn=arn, statementId="ReadLocales", effect="Allow",
        principal=who, action=["lex:ListBotLocales"],
    )["revisionId"]
    assert _REV.fullmatch(current) and current != older, (
        f"the second statement returned revision {current!r} after {older!r}"
    )

    got = _refused(lambda: lex.delete_resource_policy_statement(
        resourceArn=arn, statementId="ReadLocales", expectedRevisionId=older,
    ))
    assert got == (
        "PreconditionFailedException",
        f"The request failed because the expectedRevisionId {older} in the request for a policy of "
        f"resource {arn} doesn't match the current revisionId. Remove the expectedRevisionId field, "
        "or use the DescribeResourcePolicy operation to retrieve the latest revisionId and try again.",
    ), f"a delete at stale revision {older!r} answered {got!r}"

    kept = _policy(lex, arn)
    assert kept == (["ReadBot", "ReadLocales"], current), (
        f"after the refused delete the policy served {kept!r}, expected both statements at {current!r}"
    )

    lex.delete_resource_policy_statement(
        resourceArn=arn, statementId="ReadLocales", expectedRevisionId=current,
    )
    left, revision = _policy(lex, arn)
    assert left == ["ReadBot"], f"after the accepted delete the policy served {left!r}"
    assert _REV.fullmatch(revision) and revision not in (older, current), (
        f"after the accepted delete the policy is at revision {revision!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
