"""list-organization-recommendation-resources-unknown-exclusion-status-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-organization-recommendation-resources-unknown-exclusion-status-rejected"
GROUP = "enum-validation"
SERVICES = ["trustedadvisor"]


def _rejection(call):
    """The (code, message) pair ``call`` is refused with; it must not succeed."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request should have been refused, it returned {reply!r}")


def _outcome(call):
    """(HTTP status, error code) ``call`` is answered with; (200, None) for a success."""
    try:
        call()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"]
    return 200, None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListOrganizationRecommendationResources refuses an exclusionStatus outside its enum with
    ValidationException listing excluded and included, and each listed value clears validation."""
    ta = ctx.client("trustedadvisor")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    org_rec = (
        f"arn:{partition}:trustedadvisor:::organization-recommendation/"
        "00000000-0000-0000-0000-000000000000"
    )

    got = _rejection(
        lambda: ta.list_organization_recommendation_resources(
            organizationRecommendationIdentifier=org_rec, exclusionStatus="ignored"
        )
    )
    # The order of the listed values is not documented, so either order is the exact message.
    head = (
        "1 validation error detected: Value 'ignored' at 'exclusionStatus' failed to satisfy "
        "constraint: Member must satisfy enum value set: "
    )
    allowed = {
        ("ValidationException", head + "[excluded, included]"),
        ("ValidationException", head + "[included, excluded]"),
    }
    assert got in allowed, f"exclusionStatus 'ignored' answered {got!r}, expected one of {allowed!r}"

    for legal in ("excluded", "included"):
        control = _outcome(
            lambda value=legal: ta.list_organization_recommendation_resources(
                organizationRecommendationIdentifier=org_rec, exclusionStatus=value
            )
        )
        status, code = control
        assert code != "ValidationException" and status != 400 and status < 500, (
            f"exclusionStatus {legal!r} answered {control!r}, expected it to clear validation"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
