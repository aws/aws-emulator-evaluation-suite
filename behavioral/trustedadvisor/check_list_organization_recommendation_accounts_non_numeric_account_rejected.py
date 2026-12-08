"""list-organization-recommendation-accounts-non-numeric-account-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-organization-recommendation-accounts-non-numeric-account-rejected"
GROUP = "identifier-validation"
SERVICES = ["trustedadvisor"]

# Twelve characters, so the length bound holds and only the digits-only pattern is violated.
_NOT_DIGITS = "12345678901a"


def _refused_with(call):
    """Run ``call``; return its error (code, message), raising when it is not refused."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, got a successful answer {out!r}")


def _answered_with(call):
    """Run ``call``; return its (HTTP status, error code), or (200, None) when it succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"]
    return 200, None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListOrganizationRecommendationAccounts refuses an affectedAccountId holding a letter with
    ValidationException naming the digits pattern, while the caller's own account id clears
    validation."""
    ta = ctx.client("trustedadvisor")
    caller = ctx.client("sts").get_caller_identity()
    partition = caller["Arn"].split(":")[1]
    own_account = caller["Account"]
    assert len(own_account) == 12 and own_account.isdigit(), "caller account id is not 12 digits"
    org_rec = (
        f"arn:{partition}:trustedadvisor:::organization-recommendation/"
        "00000000-0000-0000-0000-000000000000"
    )

    got = _refused_with(
        lambda: ta.list_organization_recommendation_accounts(
            organizationRecommendationIdentifier=org_rec, affectedAccountId=_NOT_DIGITS
        )
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_NOT_DIGITS}' at 'affectedAccountId' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: \\d+",
    )
    assert got == want, f"non-numeric affectedAccountId answered {got!r}, expected {want!r}"

    control = _answered_with(
        lambda: ta.list_organization_recommendation_accounts(
            organizationRecommendationIdentifier=org_rec, affectedAccountId=own_account
        )
    )
    status, code = control
    assert code != "ValidationException" and status != 400 and status < 500, (
        f"a 12-digit affectedAccountId answered {control!r}, expected it to clear validation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
