"""explicit-deny-on-offering-rates-overrides-wildcard-allow."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-deny-on-offering-rates-overrides-wildcard-allow"
GROUP = "iam-policy"
SERVICES = ["iam", "savingsplans", "sts"]

_INLINE = "plans-read-with-deny"
_RATES = "savingsplans:DescribeSavingsPlansOfferingRates"
# Savings Plans has one global endpoint, served from this Region; its denials name it.
_HOME_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup, treating only ``not_found`` codes as a resource already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _write_policy(iam, role: str, *, deny_rates: bool) -> None:
    statements = [{"Effect": "Allow", "Action": "savingsplans:Describe*", "Resource": "*"}]
    if deny_rates:
        statements.append({"Effect": "Deny", "Action": _RATES, "Resource": "*"})
    iam.put_role_policy(RoleName=role, PolicyName=_INLINE, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))


def _session(ctx, sts, role_arn: str, name: str):
    """Savings Plans client for a new session of ``role_arn``; waits out trust propagation."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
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


def _try(call):
    """``("ok", result)`` or the refusal's ``(code, message)``."""
    try:
        return "ok", call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _lambda_rate_products(sp) -> list[str]:
    rates = sp.describe_savings_plans_offering_rates(
        savingsPlanTypes=["Compute"], savingsPlanPaymentOptions=["No Upfront"],
        products=["Lambda"], maxResults=5,
    )["searchResults"]
    return sorted({r["productType"] for r in rates})


def _offering_plan_types(sp) -> list[str]:
    found = sp.describe_savings_plans_offerings(
        planTypes=["EC2Instance"], paymentOptions=["All Upfront"], currencies=["USD"],
        maxResults=5,
    )["searchResults"]
    return sorted({o["planType"] for o in found})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny on DescribeSavingsPlansOfferingRates refuses it under an Allow of
    savingsplans:Describe*, sibling reads still pass, and dropping the Deny admits the call.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    caller = ctx.client("savingsplans")

    assert _lambda_rate_products(caller) == ["Lambda"], "the caller's own Lambda rates were empty"
    assert _offering_plan_types(caller) == ["EC2Instance"], "the caller saw no EC2Instance offering"

    role = ctx.unique_name("sim2real-xsvc-spdeny-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_INLINE), "NoSuchEntity"))
    _write_policy(iam, role, deny_rates=True)

    # The policy is in force once a fresh session reads offerings under the wildcard Allow.
    for attempt in range(10):
        name = f"deny-{attempt}"
        sp = _session(ctx, sts, role_arn, name)
        sibling = _try(lambda: _offering_plan_types(sp))
        if sibling[0] == "ok" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert sibling == ("ok", ["EC2Instance"]), f"Describe* allowed offerings, yet they gave {sibling!r}"

    refused = _try(lambda: _lambda_rate_products(sp))
    want = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{name} is not authorized to "
        f"perform: {_RATES} on resource: arn:aws:savingsplans:{_HOME_REGION}:{ctx.account}:"
        "/DescribeSavingsPlansOfferingRates with an explicit deny in an identity-based policy",
    )
    assert refused == want, f"offering rates under an explicit Deny: expected {want!r}, got {refused!r}"

    _write_policy(iam, role, deny_rates=False)
    for attempt in range(10):
        sp = _session(ctx, sts, role_arn, f"open-{attempt}")
        admitted = _try(lambda: _lambda_rate_products(sp))
        if admitted[0] == "ok" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert admitted == ("ok", ["Lambda"]), f"with the Deny removed, offering rates gave {admitted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
