"""get-organization-recommendation-account-resource-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-organization-recommendation-account-resource-type-rejected"
GROUP = "identifier-validation"
SERVICES = ["trustedadvisor"]

_NIL_ID = "00000000-0000-0000-0000-000000000000"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _status_and_code(call):
    """(HTTP status, code) of the answer to ``call``: (200, None) when it succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"]
    return 200, None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetOrganizationRecommendation refuses an ARN of the account-level recommendation type with
    ValidationException naming the organization-recommendation pattern, while the same ARN with the
    organization-recommendation type clears validation."""
    ta = ctx.client("trustedadvisor")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    assert partition.startswith("aws"), f"caller ARN partition has an unexpected form: {partition!r}"

    wrong_type = f"arn:{partition}:trustedadvisor:::recommendation/{_NIL_ID}"
    got = _refusal(
        lambda: ta.get_organization_recommendation(organizationRecommendationIdentifier=wrong_type)
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{wrong_type}' at "
        "'organizationRecommendationIdentifier' failed to satisfy constraint: Member must satisfy "
        "regular expression pattern: arn:[\\w-]+:trustedadvisor:::organization-recommendation\\/[\\w-]+",
    )
    assert got == want, f"account-level resource type answered {got!r}, expected {want!r}"

    # Same ARN with the organization-recommendation type: whatever the caller's access, the answer
    # is a success or a later refusal, never a 400 validation refusal or a server fault.
    right_type = f"arn:{partition}:trustedadvisor:::organization-recommendation/{_NIL_ID}"
    control = _status_and_code(
        lambda: ta.get_organization_recommendation(organizationRecommendationIdentifier=right_type)
    )
    status, code = control
    assert code != "ValidationException" and status != 400 and status < 500, (
        f"a well-formed organization-recommendation ARN answered {control!r}, expected it to "
        "clear validation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
