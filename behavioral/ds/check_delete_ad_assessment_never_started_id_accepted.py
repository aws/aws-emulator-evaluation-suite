"""delete-ad-assessment-never-started-id-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-ad-assessment-never-started-id-accepted"
GROUP = "assessment"
SERVICES = ["ds"]

# Matches ^da-[0-9a-f]{18}$, and no assessment of this account carries it.
_NEVER_STARTED = "da-0f1e2d3c4b5a697887"
# One character outside the hex alphabet.
_MALFORMED = "da-0f1e2d3c4b5a69788z"


def _refusal(fn):
    """(code, message, request id) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata") or {}
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), meta.get("RequestId")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _assert_absent(ds, when):
    code, message, request_id = _refusal(lambda: ds.describe_ad_assessment(AssessmentId=_NEVER_STARTED))
    expected = f"Assessment Id {_NEVER_STARTED} does not exist. : RequestId: {request_id}"
    assert (code, message) == ("EntityDoesNotExistException", expected), (
        f"DescribeADAssessment {when} answered {code!r} {message!r}"
    )


def _listed(ds):
    ids, token = set(), None
    while True:
        page = ds.list_ad_assessments(**({"NextToken": token} if token else {}))
        ids.update(a["AssessmentId"] for a in page["Assessments"])
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteADAssessment accepts a well-formed assessment id the account never started and echoes
    it, while DescribeADAssessment refuses that id before and after; only an id outside the da-
    pattern is refused, by validation.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_DeleteADAssessment.html
    """
    ds = ctx.client("ds")

    _assert_absent(ds, "before the delete")
    assert _NEVER_STARTED not in _listed(ds), "ListADAssessments names the never-started id"

    deleted = ds.delete_ad_assessment(AssessmentId=_NEVER_STARTED)
    assert deleted.get("AssessmentId") == _NEVER_STARTED, (
        f"DeleteADAssessment echoed {deleted.get('AssessmentId')!r}, not the id it was given"
    )

    _assert_absent(ds, "after the delete")
    assert _NEVER_STARTED not in _listed(ds), "ListADAssessments names the id after its delete"

    code, message, _ = _refusal(lambda: ds.delete_ad_assessment(AssessmentId=_MALFORMED))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{_MALFORMED}' at 'assessmentId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^da-[0-9a-f]{18}$",
    ), f"DeleteADAssessment on an id outside the pattern answered {code!r} {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
