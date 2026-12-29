"""filter-key-and-match-option-both-invalid-reports-both."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-key-and-match-option-both-invalid-reports-both"
GROUP = "overly-permissive"
SERVICES = ["bcm-recommended-actions"]


def _refused(fn) -> dict:
    """The error response ``fn`` raises; an unexpected success raises, naming the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"a filter with an unknown key and match option was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One ActionFilter whose key and matchOption are both outside their enums is refused with a single
    ValidationException that names both members, not only the first one found."""
    client = ctx.client("bcm-recommended-actions")

    control = client.list_recommended_actions(
        filter={"actions": [{"key": "TYPE", "matchOption": "NOT_EQUALS", "values": ["CREATE_BUDGET"]}]}
    )
    assert isinstance(control["recommendedActions"], list), f"no action list: {control!r}"

    response = _refused(lambda: client.list_recommended_actions(
        filter={"actions": [{"key": "ACCOUNT_ID", "matchOption": "STARTS_WITH", "values": ["CREATE_BUDGET"]}]}
    ))
    error = response["Error"]
    assert error.get("Code") == "ValidationException", f"expected ValidationException, got {error.get('Code')!r}"
    expected = (
        "2 validation errors detected: Value at 'filter.actions.1.member.key' failed to satisfy "
        "constraint: Member must satisfy enum value set: [FEATURE, TYPE, SEVERITY]; "
        "Value at 'filter.actions.1.member.matchOption' failed to satisfy constraint: "
        "Member must satisfy enum value set: [NOT_EQUALS, EQUALS]"
    )
    assert error.get("Message") == expected, f"expected {expected!r}, got {error.get('Message')!r}"
    fields = sorted(f.get("name") for f in response.get("fieldList", []))
    assert fields == ["filter.actions.1.member.key", "filter.actions.1.member.matchOption"], (
        f"fieldList names {fields!r}, expected both the key and the matchOption member"
    )
    assert response.get("reason") == "fieldValidationFailed", (
        f"expected reason 'fieldValidationFailed', got {response.get('reason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
