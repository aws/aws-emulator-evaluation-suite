"""update-organization-recommendation-lifecycle-reason-over-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-organization-recommendation-lifecycle-reason-over-limit-rejected"
GROUP = "length-validation"
SERVICES = ["trustedadvisor"]

_REASON_MAX = 4096


def _denial(call):
    """Return (code, message) of the refusal ``call`` raises; succeeding is a failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the update was answered {resp!r}")


def _status_of(call):
    """(HTTP status, code) of the refusal ``call`` raises; succeeding is a failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"]
    raise AssertionError(f"a nonexistent recommendation was updated: {resp!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateOrganizationRecommendationLifecycle refuses an updateReason one past 4096 characters
    with ValidationException that names the member but not its sensitive value, while 4096 characters
    clear validation."""
    ta = ctx.client("trustedadvisor")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    # A recommendation that does not exist, so neither update below has anything to change.
    org_rec = (
        f"arn:{partition}:trustedadvisor:::organization-recommendation/"
        "00000000-0000-0000-0000-000000000000"
    )

    def update(reason: str):
        return ta.update_organization_recommendation_lifecycle(
            organizationRecommendationIdentifier=org_rec,
            lifecycleStage="dismissed",
            updateReasonCode="not_applicable",
            updateReason=reason,
        )

    got = _denial(lambda: update("x" * (_REASON_MAX + 1)))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'updateReason' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_REASON_MAX}",
    )
    assert got == want, f"an over-long updateReason answered {got!r}, expected {want!r}"

    at_limit = _status_of(lambda: update("x" * _REASON_MAX))
    status, code = at_limit
    assert code != "ValidationException" and status != 400 and status < 500, (
        f"an updateReason of {_REASON_MAX} characters answered {at_limit!r}, expected it to "
        "clear validation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
