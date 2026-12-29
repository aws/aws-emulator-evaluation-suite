"""get-recommendations-campaign-prefix-allow-other-campaign-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-recommendations-campaign-prefix-allow-other-campaign-rejected"
GROUP = "authorization"
SERVICES = ["iam", "personalize-runtime"]

ACTION = "personalize:GetRecommendations"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, missing_code):
    """Cleanup that runs ``undo`` and accepts only ``missing_code`` as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return run_it


def _session_for(ctx, role_arn, session):
    """Credentials of ``role_arn``; a just-created role may refuse AssumeRole until it propagates."""
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)
            return got["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _settled(call, *, stale_codes, budget_s):
    """Repeat ``call`` while it answers one of ``stale_codes`` (a change not yet in effect)."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        code, message = _refusal(call)
        if code not in stale_codes or time.monotonic() > deadline:
            return code, message
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    return code, message


def _allow_document(resources):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ACTION, "Resource": resources}],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An identity policy allowing GetRecommendations only on campaign/<prefix>* lets a call on
    such a campaign reach the lookup but refuses another campaign with AccessDeniedException, until
    the policy also names that campaign."""
    iam = ctx.client("iam")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    wait_s = max(30.0, min(120.0, (left - 60.0) / 3))

    role = ctx.unique_name("sim2real-xsvc-prt-scope-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"unexpected role ARN shape {role_arn!r}"

    prefix = ctx.unique_name("sim2real-xsvc-in-")
    arn_base = f"arn:aws:personalize:{ctx.region}:{ctx.account}:campaign/"
    inside = f"{arn_base}{prefix}-shop"
    outside = f"{arn_base}{ctx.unique_name('sim2real-xsvc-out-')}"

    iam.put_role_policy(RoleName=role, PolicyName="scoped", PolicyDocument=_allow_document(f"{arn_base}{prefix}*"))
    ctx.on_cleanup(_gone_ok(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="scoped"), "NoSuchEntity"))

    session = ctx.unique_name("prt-")
    creds = _session_for(ctx, role_arn, session)
    rt = ctx.client("personalize-runtime", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    user = "user-1"

    # Control: the campaign under the allowed prefix is authorized and reaches the campaign lookup.
    # A new session token can be refused as invalid until it reaches the service.
    got = _settled(lambda: rt.get_recommendations(campaignArn=inside, userId=user),
                   stale_codes=("AccessDeniedException", "UnrecognizedClientException"), budget_s=wait_s)
    assert got == ("InvalidInputException", f"{inside} does not exist or is not active yet."), (
        f"allowed campaign: expected the not-found lookup answer, got {got!r}")

    # The one break: a campaign outside the prefix is refused before any lookup.
    denied = _refusal(lambda: rt.get_recommendations(campaignArn=outside, userId=user))
    expected_denial = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to perform: "
        f"{ACTION} on resource: {outside} because no identity-based policy allows the {ACTION} action"
    )
    assert denied == ("AccessDeniedException", expected_denial), (
        f"campaign outside the prefix: expected AccessDeniedException {expected_denial!r}, got {denied!r}")

    # Restore: the policy names the other campaign too, and the identical call now reaches the lookup.
    iam.put_role_policy(RoleName=role, PolicyName="scoped",
                        PolicyDocument=_allow_document([f"{arn_base}{prefix}*", outside]))
    after = _settled(lambda: rt.get_recommendations(campaignArn=outside, userId=user),
                     stale_codes=("AccessDeniedException",), budget_s=wait_s)
    assert after == ("InvalidInputException", f"{outside} does not exist or is not active yet."), (
        f"after widening the policy: expected the not-found lookup answer, got {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
