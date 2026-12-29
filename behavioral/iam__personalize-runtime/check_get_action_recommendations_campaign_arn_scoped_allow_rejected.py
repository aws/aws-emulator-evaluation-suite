"""get-action-recommendations-campaign-arn-scoped-allow-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-action-recommendations-campaign-arn-scoped-allow-rejected"
GROUP = "authorization"
SERVICES = ["iam", "personalize-runtime"]

ACTIONS = "personalize:GetActionRecommendations"
ITEMS = "personalize:GetRecommendations"


def _rejection(call):
    """(code, message) from the ClientError ``call`` raises; success is a failure of the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it returned {out!r}")


def _delete_quietly_if_absent(undo):
    """Teardown that raises on anything but IAM's NoSuchEntity."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return act


def _role_keys(ctx, role_arn, session):
    """Temporary keys for ``role_arn``, retrying AccessDenied while the new role propagates."""
    sts = ctx.client("sts")
    gap = 1.0
    for i in range(8):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or i == 7:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 8.0)
    raise AssertionError("unreachable")


def _past_denial(call, budget_s, pending=("AccessDeniedException",)):
    """``call``'s refusal once it is no longer a ``pending`` code, the propagation answers."""
    stop = time.monotonic() + budget_s
    gap = 1.0
    for _ in range(10):
        seen = _rejection(call)
        if seen[0] not in pending or time.monotonic() > stop:
            return seen
        time.sleep(gap)
        gap = min(gap * 2, 10.0)
    return seen


def _document(action_resource, campaign_arn):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Items", "Effect": "Allow", "Action": ITEMS, "Resource": campaign_arn},
            {"Sid": "Actions", "Effect": "Allow", "Action": ACTIONS, "Resource": action_resource},
        ],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetActionRecommendations is authorized without a campaign resource: an Allow naming the
    campaign ARN is refused with AccessDeniedException naming no resource, while the same Allow
    works for GetRecommendations, and an Allow on * reaches the campaign lookup."""
    iam = ctx.client("iam")
    t = ctx.time_left()
    t = 900.0 if t is None else t
    budget_s = max(30.0, min(120.0, (t - 60.0) / 3))

    role = ctx.unique_name("sim2real-xsvc-prt-act-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_delete_quietly_if_absent(lambda r=role: iam.delete_role(RoleName=r)))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN has shape {arn!r}"

    campaign = f"arn:aws:personalize:{ctx.region}:{ctx.account}:campaign/{ctx.unique_name('sim2real-xsvc-act-')}"
    iam.put_role_policy(RoleName=role, PolicyName="recs", PolicyDocument=_document(campaign, campaign))
    ctx.on_cleanup(_delete_quietly_if_absent(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="recs")))

    session = ctx.unique_name("act-")
    k = _role_keys(ctx, arn, session)
    rt = ctx.client("personalize-runtime", creds={
        "aws_access_key_id": k["AccessKeyId"],
        "aws_secret_access_key": k["SecretAccessKey"],
        "aws_session_token": k["SessionToken"],
    })

    # Control: the policy is in effect, and its campaign-scoped Allow authorizes GetRecommendations.
    # The new session token may also be refused as invalid until it reaches the service.
    items = _past_denial(lambda: rt.get_recommendations(campaignArn=campaign, userId="u-7"), budget_s,
                         pending=("AccessDeniedException", "UnrecognizedClientException"))
    assert items == ("InvalidInputException", f"{campaign} does not exist or is not active yet."), (
        f"GetRecommendations under the campaign-scoped Allow: expected the lookup answer, got {items!r}")

    # The same campaign-scoped Allow does not authorize GetActionRecommendations on that campaign.
    refused = _rejection(lambda: rt.get_action_recommendations(campaignArn=campaign, userId="u-7"))
    want = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to perform: "
        f"{ACTIONS} because no identity-based policy allows the {ACTIONS} action"
    )
    assert refused == ("AccessDeniedException", want), (
        f"GetActionRecommendations under the campaign-scoped Allow: expected {want!r}, got {refused!r}")

    # Restore: an Allow on * for the action lets the identical call reach the campaign lookup.
    iam.put_role_policy(RoleName=role, PolicyName="recs", PolicyDocument=_document("*", campaign))
    reached = _past_denial(lambda: rt.get_action_recommendations(campaignArn=campaign, userId="u-7"), budget_s)
    assert reached == ("InvalidInputException", f"{campaign} does not exist or is not active yet."), (
        f"GetActionRecommendations under an Allow on *: expected the lookup answer, got {reached!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
