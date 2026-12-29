"""get-personalized-ranking-explicit-deny-on-campaign-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-personalized-ranking-explicit-deny-on-campaign-rejected"
GROUP = "authorization"
SERVICES = ["iam", "personalize-runtime"]

RANKING = "personalize:GetPersonalizedRanking"


def _refused(call):
    """(code, message) raised by ``call``; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _cleanup_tolerating(missing, undo):
    """A teardown for ``undo`` that treats only the ``missing`` code as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return go


def _assume(ctx, role_arn, session):
    """Assume ``role_arn``; a new role answers AccessDenied to AssumeRole until IAM propagates it."""
    sts = ctx.client("sts")
    delay = 1.0
    for n in range(8):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or n == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _until_not_denied(call, budget_s, waiting=("AccessDeniedException",)):
    """Answer of ``call`` once it stops returning a ``waiting`` code (a change still propagating)."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    for _ in range(10):
        answer = _refused(call)
        if answer[0] not in waiting or time.monotonic() > deadline:
            return answer
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    return answer


def _policy(blocked_arn):
    statements = [{"Sid": "RankAnywhere", "Effect": "Allow", "Action": RANKING, "Resource": "*"}]
    if blocked_arn:
        statements.append({"Sid": "NotThisOne", "Effect": "Deny", "Action": RANKING, "Resource": blocked_arn})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Deny on one campaign ARN overrides an Allow on * for GetPersonalizedRanking: that campaign is
    refused with AccessDeniedException while any other reaches the lookup, and removing the Deny
    lets the identical call through."""
    iam = ctx.client("iam")
    remaining = ctx.time_left()
    remaining = 900.0 if remaining is None else remaining
    budget_s = max(30.0, min(120.0, (remaining - 60.0) / 3))

    role = ctx.unique_name("sim2real-xsvc-prt-deny-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    created = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_cleanup_tolerating("NoSuchEntity", lambda r=role: iam.delete_role(RoleName=r)))
    assert created["Arn"] == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN shape {created['Arn']!r}"

    campaigns = f"arn:aws:personalize:{ctx.region}:{ctx.account}:campaign/"
    blocked = campaigns + ctx.unique_name("sim2real-xsvc-blocked-")
    open_one = campaigns + ctx.unique_name("sim2real-xsvc-open-")

    iam.put_role_policy(RoleName=role, PolicyName="rank", PolicyDocument=_policy(blocked))
    ctx.on_cleanup(_cleanup_tolerating(
        "NoSuchEntity", lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="rank")))

    session = ctx.unique_name("rank-")
    keys = _assume(ctx, created["Arn"], session)
    rt = ctx.client("personalize-runtime", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    items = ["item-a", "item-b", "item-c"]

    # Control: the Allow on * is in effect, so a campaign the Deny does not name reaches the lookup.
    # The new session token may also be refused as invalid until it reaches the service.
    control = _until_not_denied(
        lambda: rt.get_personalized_ranking(campaignArn=open_one, userId="u-1", inputList=items), budget_s,
        waiting=("AccessDeniedException", "UnrecognizedClientException"))
    assert control == ("InvalidInputException", f"{open_one} does not exist or is not active yet."), (
        f"campaign without a Deny: expected the not-found lookup answer, got {control!r}")

    # The one break: the explicitly denied campaign, in the same policy document as the Allow.
    denial = _refused(lambda: rt.get_personalized_ranking(campaignArn=blocked, userId="u-1", inputList=items))
    want = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to perform: "
        f"{RANKING} on resource: {blocked} with an explicit deny in an identity-based policy"
    )
    assert denial == ("AccessDeniedException", want), (
        f"denied campaign: expected AccessDeniedException {want!r}, got {denial!r}")

    # Restore: the same policy without its Deny lets the identical call reach the lookup.
    iam.put_role_policy(RoleName=role, PolicyName="rank", PolicyDocument=_policy(None))
    lifted = _until_not_denied(
        lambda: rt.get_personalized_ranking(campaignArn=blocked, userId="u-1", inputList=items), budget_s)
    assert lifted == ("InvalidInputException", f"{blocked} does not exist or is not active yet."), (
        f"after removing the Deny: expected the not-found lookup answer, got {lifted!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
