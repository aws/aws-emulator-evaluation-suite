"""start-primary-email-update-self-target-denied."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-primary-email-update-self-target-denied"
GROUP = "overly-permissive"
SERVICES = ["account"]


# sweep:never — with management credentials it changes organization-wide or management-account state; it runs only in an isolated organization lab account
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "identity:standalone", "phase:standalone", "plane:control", "sweep:never")
def run(ctx) -> None:
    """StartPrimaryEmailUpdate targeting the caller's own AccountId is rejected with
    AccessDeniedException and starts no update (GetPrimaryEmailUpdateStatus has nothing to read),
    while an unrelated account call keeps working.
    """
    _require_no_organization(ctx.client("organizations"))
    account = ctx.client("account")

    own_account_id = account.get_account_information()["AccountId"]

    code = _error_code(
        lambda: account.start_primary_email_update(
            AccountId=own_account_id,
            PrimaryEmail="sim2real-behav-not-an-email-address",
        )
    )
    assert code == "AccessDeniedException", f"expected AccessDeniedException, got {code!r}"

    # the effect must be absent: no update request was created
    status_code = _error_code(lambda: account.get_primary_email_update_status())
    assert status_code == "ValidationException", f"expected ValidationException, got {status_code!r}"

    # positive control: an ordinary, unrelated account call still succeeds
    info = account.get_account_information()
    assert info["AccountId"] == own_account_id, (
        "GetAccountInformation returned a different AccountId than the first call"
    )


def _error_code(fn):
    """Call fn(); return its botocore error code. An unexpected SUCCESS raises, because an emulator
    ACCEPTING input real AWS refuses is the strongest signal available."""
    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"]
    raise AssertionError(
        f"real AWS rejects this call, but it SUCCEEDED (response keys: {sorted(result)})"
    )


def _require_no_organization(orgs) -> None:
    try:
        orgs.describe_organization()
    except ClientError as e:
        if e.response["Error"]["Code"] == "AWSOrganizationsNotInUseException":
            return
        raise
    raise RuntimeError(
        "precondition: the caller belongs to an organization; this check runs only in an "
        "account that belongs to none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
