"""describe-configuration-templates-service-filter-past-255-characters-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-configuration-templates-service-filter-past-255-characters-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_BOUND = "1 validation error detected: Value at 'service' failed to satisfy constraint: "
_TOO_LONG = _BOUND + "Member must have length less than or equal to 255"
_TOO_SHORT = _BOUND + "Member must have length greater than or equal to 1"


def _refusal(call):
    """``(code, message)`` of a refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, DescribeConfigurationTemplates returned {answer!r}")


def _services_listed(logs, service):
    """The service named by every template the filter returns, across at most five pages."""
    named, token = [], None
    for _ in range(5):
        page = logs.describe_configuration_templates(
            service=service, limit=50, **({"nextToken": token} if token else {}))
        named += [t["service"] for t in page["configurationTemplates"]]
        token = page.get("nextToken")
        if not token:
            return named
    raise AssertionError(f"the {service!r} filter was still paging after five pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The service filter takes 1 to 255 characters: 255 is accepted and matches nothing, while
    256 characters or none is refused with the bound it broke; a real name filters to itself.
    """
    logs = ctx.client("logs")
    # The SDK refuses an empty string locally; without its validation the service decides.
    unchecked = ctx.client("logs", config=Config(parameter_validation=False))

    named = _services_listed(logs, "logs")
    assert named, "the 'logs' filter returned no configuration templates"
    others = sorted(set(named) - {"logs"})
    assert not others, f"the 'logs' filter returned templates of other services: {others!r}"

    at_bound = "z" * 255
    assert _services_listed(logs, at_bound) == [], (
        "a 255-character service name that names no service should match no template")

    past = _refusal(lambda: logs.describe_configuration_templates(service="z" * 256))
    assert past == ("ValidationException", _TOO_LONG), f"a 256-character name was answered {past!r}"

    empty = _refusal(lambda: unchecked.describe_configuration_templates(service=""))
    assert empty == ("ValidationException", _TOO_SHORT), f"an empty name was answered {empty!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
