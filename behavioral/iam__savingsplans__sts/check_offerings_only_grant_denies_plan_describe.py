"""offerings-only-grant-denies-plan-describe."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "offerings-only-grant-denies-plan-describe"
GROUP = "iam-policy"
SERVICES = ["iam", "savingsplans", "sts"]

_POLICY_NAME = "savings-plans-access"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put_grant(iam, role: str, actions: list[str]) -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(doc))


def _plans_client(ctx, sts, role_arn: str, session: str):
    """A Savings Plans client signed by a fresh session of the role; retries trust propagation."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("savingsplans", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _outcome(call):
    """``("ok", value)`` for an answered call, else ``(code, message)``."""
    try:
        return "ok", call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _offering_kinds(sp) -> list[tuple[str, str]]:
    page = sp.describe_savings_plans_offerings(
        planTypes=["Compute"], durations=[31536000], paymentOptions=["No Upfront"],
        currencies=["USD"], maxResults=5,
    )["searchResults"]
    return sorted({(o["planType"], o["paymentOption"]) for o in page})


def _plans_by_id(sp, plan_id: str) -> list[str]:
    plans = sp.describe_savings_plans(savingsPlanIds=[plan_id])["savingsPlans"]
    return [p["savingsPlanId"] for p in plans]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed only DescribeSavingsPlansOfferings reads offerings but is denied
    DescribeSavingsPlans; adding that action to the same policy lets the read through.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_savingsplans.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    own = ctx.client("savingsplans")
    absent_id = str(uuid.uuid4())

    role = ctx.unique_name("sim2real-xsvc-spoffer-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"))
    _put_grant(iam, role, ["savingsplans:DescribeSavingsPlansOfferings"])

    expected_kinds = _offering_kinds(own)
    assert expected_kinds == [("Compute", "No Upfront")], (
        f"the caller's own filtered offerings had kinds {expected_kinds!r}"
    )

    # The grant settles when a fresh session can read offerings.
    for attempt in range(10):
        session = f"offer-{attempt}"
        sp = _plans_client(ctx, sts, role_arn, session)
        offered = _outcome(lambda: _offering_kinds(sp))
        if offered[0] == "ok" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert offered == ("ok", expected_kinds), (
        f"with the offerings grant, DescribeSavingsPlansOfferings gave {offered!r}"
    )

    denied = _outcome(lambda: _plans_by_id(sp, absent_id))
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"
    want = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: savingsplans:DescribeSavingsPlans "
        f"on resource: arn:aws:savingsplans::{ctx.account}:savingsplan/* because no "
        "identity-based policy allows the savingsplans:DescribeSavingsPlans action",
    )
    assert denied == want, f"DescribeSavingsPlans without its action: expected {want!r}, got {denied!r}"

    assert _plans_by_id(own, absent_id) == [], "the caller's own describe of a new id was not empty"
    _put_grant(iam, role, ["savingsplans:DescribeSavingsPlansOfferings",
                           "savingsplans:DescribeSavingsPlans"])
    for attempt in range(10):
        sp = _plans_client(ctx, sts, role_arn, f"plans-{attempt}")
        listed = _outcome(lambda: _plans_by_id(sp, absent_id))
        if listed[0] == "ok" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert listed == ("ok", []), f"with both actions granted, DescribeSavingsPlans gave {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
