"""list-organization-recommendations-max-results-over-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-organization-recommendations-max-results-over-limit-rejected"
GROUP = "range-validation"
SERVICES = ["trustedadvisor"]

_PAGE_MAX = 200


def _refusal_pair(call):
    """(code, message) of the refusal; an answer without one raises."""
    try:
        page = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the listing should have been refused, it returned {page!r}")


def _status_code_pair(call):
    """(HTTP status, error code) of the answer; a returned page is (200, None)."""
    try:
        call()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"]
    return 200, None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListOrganizationRecommendations refuses maxResults 201 with ValidationException stating
    the 200 upper bound, while maxResults 200 clears validation."""
    ta = ctx.client("trustedadvisor")

    got = _refusal_pair(lambda: ta.list_organization_recommendations(maxResults=_PAGE_MAX + 1))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_PAGE_MAX + 1}' at 'maxResults' failed to satisfy "
        f"constraint: Member must have value less than or equal to {_PAGE_MAX}",
    )
    assert got == want, f"maxResults {_PAGE_MAX + 1} answered {got!r}, expected {want!r}"

    at_limit = _status_code_pair(lambda: ta.list_organization_recommendations(maxResults=_PAGE_MAX))
    status, code = at_limit
    assert code != "ValidationException" and status != 400 and status < 500, (
        f"maxResults {_PAGE_MAX} answered {at_limit!r}, expected it to clear validation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
