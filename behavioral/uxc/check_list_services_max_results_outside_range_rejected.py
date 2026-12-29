"""list-services-max-results-outside-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-services-max-results-outside-range-rejected"
GROUP = "validation"
SERVICES = ["uxc"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected a ValidationException, but the call returned "
        f"{len(answer.get('services', []))} identifiers"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListServices accepts maxResults 1 and 1000 and refuses 0 and 1001 with ValidationException,
    so a page size outside the documented range is never silently clamped.
    """
    uxc = ctx.client("uxc", config=Config(parameter_validation=False))

    smallest = uxc.list_services(maxResults=1)
    assert len(smallest["services"]) == 1, (
        f"maxResults=1 returned {len(smallest['services'])} identifiers, expected 1"
    )
    largest = uxc.list_services(maxResults=1000)
    assert len(largest["services"]) > 1, (
        f"maxResults=1000 returned {len(largest['services'])} identifiers, expected the catalog"
    )

    for value, bound in ((0, "greater than or equal to 1"), (1001, "less than or equal to 1000")):
        got = _refusal(lambda v=value: uxc.list_services(maxResults=v))
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{value}' at 'maxResults' failed to satisfy "
            f"constraint: Member must have value {bound}",
        )
        assert got == expected, f"maxResults={value} was answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
