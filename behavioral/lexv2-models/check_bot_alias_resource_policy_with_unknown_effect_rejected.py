"""bot-alias-resource-policy-with-unknown-effect-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'bot-alias-resource-policy-with-unknown-effect-rejected'
GROUP = 'resource-policy'
SERVICES = ['lexv2-models']

_BOT_ID = re.compile(r"[0-9A-Z]{10}")
_ALIAS = "TSTALIASID"


def _absent_is_fine(call, *missing: str):
    """Teardown around ``call()``: only the resource's not-found ``missing`` codes are accepted."""

    def teardown() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return teardown


def _await(read, ok, what: str, limit_s: float):
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} was not settled after {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _why_refused(call):
    """``(code, message)`` AWS answered; an accepted call fails the check with the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was not refused: {answer!r}")


def _drop_bot(lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    end = time.monotonic() + 45
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("DescribeBot still answered 45s after DeleteBot")
        time.sleep(2)


def _statement(effect: str, principal: str, resource: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "AliasText", "Effect": effect, "Principal": {"AWS": principal},
        "Action": "lex:RecognizeText", "Resource": resource}]})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bot alias policy whose statement Effect is neither Allow nor Deny is refused as invalid and
    leaves the alias with no policy, while the same statement with Deny is stored.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html
    """
    lex, iam = ctx.client("lexv2-models"), ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lexeff-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_absent_is_fine(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of the name sent"
    )
    partition = role_arn.split(":")[1]

    bot_id = lex.create_bot(botName=ctx.unique_name("sim2real-behav-lexeff-"), roleArn=role_arn,
                            dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                            botTags={"sim2real": CHECK})["botId"]
    ctx.on_cleanup(_absent_is_fine(lambda: _drop_bot(lex, bot_id), "ResourceNotFoundException"))
    assert _BOT_ID.fullmatch(bot_id), f"CreateBot returned a bot id of {len(bot_id)} characters"
    _await(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available", "the bot", 120)
    _await(lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_ALIAS)["botAliasStatus"],
           lambda s: s == "Available", "the draft alias", 120)

    alias_arn = f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{_ALIAS}"
    root = f"arn:{partition}:iam::{ctx.account}:root"

    code, message = _why_refused(lambda: lex.create_resource_policy(
        resourceArn=alias_arn, policy=_statement("Permit", root, alias_arn)))
    assert (code, message) == (
        "ValidationException",
        "The resource policy isn't valid. Check the policy format and try your request again."), (
        f"a policy with Effect 'Permit' answered {code!r}: {message!r}"
    )

    code, message = _why_refused(lambda: lex.describe_resource_policy(resourceArn=alias_arn))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"There is no policy for resourceArn {alias_arn}. "
        "Create a resource-based policy and try your request again."), (
        f"after the refused create the alias policy read answered {code!r}: {message!r}"
    )

    denied = _statement("Deny", root, alias_arn)
    stored = lex.create_resource_policy(resourceArn=alias_arn, policy=denied)
    ctx.on_cleanup(_absent_is_fine(lambda: lex.delete_resource_policy(resourceArn=alias_arn),
                                   "ResourceNotFoundException"))
    assert stored["revisionId"] == "1", f"the Deny policy was stored as revision {stored['revisionId']!r}"
    held = lex.describe_resource_policy(resourceArn=alias_arn)
    assert json.loads(held["policy"]) == json.loads(denied), (
        f"the Deny policy reads back as {held['policy']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
