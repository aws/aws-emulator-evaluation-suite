"""get-sbom-export-report-id-not-lowercase-uuid-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-sbom-export-report-id-not-lowercase-uuid-rejected"
GROUP = "validation"
SERVICES = ["inspector2"]

_REPORT_ID_PATTERN = r"\b[a-f0-9]{8}\b-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-\b[a-f0-9]{12}\b"
_UNKNOWN_REPORT = "No sbom record was found with that ID in this account"
_BAD_REPORT_ID = (
    "1 validation error detected: Value at 'reportId' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {_REPORT_ID_PATTERN}"
)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"GetSbomExport was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSbomExport matches reportId as a whole lowercase UUID: a lowercase id that names no export
    reaches the lookup and is not found, while the same id upper-cased or wrapped in text is invalid.

    Reference: https://docs.aws.amazon.com/inspector/v2/APIReference/API_GetSbomExport.html
    """
    inspector = ctx.client("inspector2")
    report_id = str(uuid.uuid4())
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", report_id), report_id

    # The legal neighbour: a well-formed id passes validation and is looked up.
    got = _refusal(lambda: inspector.get_sbom_export(reportId=report_id))
    assert got == ("ResourceNotFoundException", _UNKNOWN_REPORT), (
        f"an unknown lowercase report id answered {got!r}, expected "
        f"('ResourceNotFoundException', {_UNKNOWN_REPORT!r})"
    )

    upper = report_id.upper()
    got = _refusal(lambda: inspector.get_sbom_export(reportId=upper))
    assert got == ("ValidationException", _BAD_REPORT_ID), (
        f"the upper-cased report id answered {got!r}, expected "
        f"('ValidationException', {_BAD_REPORT_ID!r})"
    )

    # The pattern has word boundaries but no anchors; the whole value must still match it.
    wrapped = f"x-{report_id}-y"
    got = _refusal(lambda: inspector.get_sbom_export(reportId=wrapped))
    assert got == ("ValidationException", _BAD_REPORT_ID), (
        f"a report id with text around a valid UUID answered {got!r}, expected "
        f"('ValidationException', {_BAD_REPORT_ID!r})"
    )

    # The refused reads changed nothing: the well-formed id is still unknown.
    got = _refusal(lambda: inspector.get_sbom_export(reportId=report_id))
    assert got == ("ResourceNotFoundException", _UNKNOWN_REPORT), (
        f"re-reading the unknown report id answered {got!r}, expected "
        f"('ResourceNotFoundException', {_UNKNOWN_REPORT!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
