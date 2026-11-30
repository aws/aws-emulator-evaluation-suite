"""upgrade-account-plan-idempotent-when-already-paid."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upgrade-account-plan-idempotent-when-already-paid"
GROUP = "state-transition"
SERVICES = ["freetier"]

_EXPECTED_MESSAGE = "Account plan upgrade failed PI vet failure"


# sweep:never — attempts the real FREE->PAID upgrade. On this kind of account (no vetted payment instrument)
# AWS refuses every attempt, but where vetting passes the call is the real, irreversible upgrade with no
# downgrade API.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """Two consecutive UpgradeAccountPlan(PAID) calls on an account without a vetted payment instrument both
    fail with ValidationException 'Account plan upgrade failed PI vet failure', and the account's plan state
    (or its ResourceNotFoundException naming the account) reads the same before and after.
    """
    freetier = ctx.client("freetier")
    account_id = ctx.client("sts").get_caller_identity()["Account"]

    # Positive control: GetAccountPlanState answers with the plan state, or for a never-enrolled account with a
    # ResourceNotFoundException naming the caller's account; either is a healthy answer.
    before_kind, before_state = _plan_state_or_not_found(freetier, account_id)

    for attempt in ("first", "second"):
        try:
            freetier.upgrade_account_plan(accountPlanType="PAID")
        except ClientError as err:
            error = err.response["Error"]
            assert error["Code"] == "ValidationException", (attempt, error)
            assert error["Message"] == _EXPECTED_MESSAGE, (attempt, error["Message"])
        else:
            raise AssertionError(
                f"{attempt} UpgradeAccountPlan(PAID) unexpectedly succeeded; expected a "
                "payment-instrument-vetting refusal on this account"
            )

    # Independent terminal read: the refused calls must not have moved the plan state at all.
    after_kind, after_state = _plan_state_or_not_found(freetier, account_id)
    assert after_kind == before_kind, (before_kind, after_kind)
    if before_kind == "state":
        assert after_state["accountPlanType"] == before_state["accountPlanType"], (
            before_state,
            after_state,
        )
        assert after_state["accountId"] == before_state["accountId"], (before_state, after_state)


def _plan_state_or_not_found(freetier, account_id):
    try:
        return "state", freetier.get_account_plan_state()
    except ClientError as err:
        error = err.response["Error"]
        assert error["Code"] == "ResourceNotFoundException", error
        assert account_id in error["Message"], error["Message"]
        return "not_found", None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
