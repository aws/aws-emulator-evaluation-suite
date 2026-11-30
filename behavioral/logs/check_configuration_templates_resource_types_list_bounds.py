"""configuration-templates-resource-types-list-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-templates-resource-types-list-bounds"
GROUP = "validation"
SERVICES = ["logs"]

_SERVICE = "cloudfront"
_KNOWN_TYPE = "distribution"
# Pattern-legal resource type names that no vended-log source defines.
_UNKNOWN_TYPES = [f"absentresource{i}" for i in range(10)]


def _templates(logs, resource_types: list[str]) -> set[tuple[str, str, str, str]]:
    """Every template DescribeConfigurationTemplates returns for the filter, across all pages."""
    found: set[tuple[str, str, str, str]] = set()
    token = None
    for _ in range(20):
        kwargs = {"service": _SERVICE, "resourceTypes": resource_types}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_configuration_templates(**kwargs)
        for t in page["configurationTemplates"]:
            found.add((t["service"], t["resourceType"], t["logType"], t["deliveryDestinationType"]))
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("DescribeConfigurationTemplates still returned a nextToken after 20 pages")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """resourceTypes takes 1 to 10 entries: ten are accepted and filter exactly as the one known
    type alone does, while an empty list and eleven entries are refused as validation errors.
    """
    logs = ctx.client("logs")
    # The SDK refuses an empty or oversized list locally; these probes must reach the service.
    raw = ctx.client("logs", config=Config(parameter_validation=False))

    single = _templates(logs, [_KNOWN_TYPE])
    assert single, f"no {_SERVICE} {_KNOWN_TYPE} configuration template was returned: {single!r}"
    off_filter = {t for t in single if t[0] != _SERVICE or t[1] != _KNOWN_TYPE}
    assert not off_filter, f"templates outside the service and resource type filter: {off_filter!r}"

    ten = [_KNOWN_TYPE] + _UNKNOWN_TYPES[:9]
    at_limit = _templates(logs, ten)
    assert at_limit == single, (
        f"ten resource types (one known) returned {sorted(at_limit)!r}, "
        f"but the known type alone returned {sorted(single)!r}"
    )

    eleven = [_KNOWN_TYPE] + _UNKNOWN_TYPES
    code, message = _refusal(
        lambda: raw.describe_configuration_templates(service=_SERVICE, resourceTypes=eleven)
    )
    assert code == "ValidationException", f"eleven resource types were refused with {code!r}"
    assert message == (
        "1 validation error detected: Value at 'resourceTypes' failed to satisfy constraint: "
        "Member must have length less than or equal to 10"
    ), f"unexpected message for eleven resource types: {message!r}"

    code, message = _refusal(
        lambda: raw.describe_configuration_templates(service=_SERVICE, resourceTypes=[])
    )
    assert code == "ValidationException", f"an empty resource type list was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value at 'resourceTypes' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    ), f"unexpected message for an empty resource type list: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
