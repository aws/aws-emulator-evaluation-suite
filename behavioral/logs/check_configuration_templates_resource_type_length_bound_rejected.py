"""configuration-templates-resource-type-length-bound-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-templates-resource-type-length-bound-rejected"
GROUP = "validation"
SERVICES = ["logs"]

# A resource type is 1 to 255 word characters; s3 vends logs for no resource type of this name.
_AT_LIMIT = "t" * 255
_OVER_LIMIT = "t" * 256
# The refusal names every constraint on a resourceTypes element, not only the one broken.
_MEMBER_CONSTRAINTS = (
    "1 validation error detected: Value at 'resourceTypes' failed to satisfy constraint: Member "
    "must satisfy constraint: [Member must have length less than or equal to 255, Member must "
    "have length greater than or equal to 1, Member must satisfy regular expression pattern: "
    "[\\w-_]*]"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _templates(logs, **filters) -> list[dict]:
    """Every configuration template matching ``filters``, across all pages."""
    found: list[dict] = []
    token = None
    for _ in range(50):
        page = logs.describe_configuration_templates(
            **filters, **({"nextToken": token} if token else {})
        )
        found.extend(page.get("configurationTemplates", []))
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError(f"pagination did not end after 50 pages; {len(found)} templates read")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resourceTypes filter element may be 1 to 255 characters: 255 is accepted and matches
    nothing, 256 and the empty string are refused, and a real type returns only its own templates.
    """
    # The SDK would refuse the empty element itself; the service's answer is the subject.
    logs = ctx.client("logs", config=Config(parameter_validation=False))

    bucket = _templates(logs, service="s3", resourceTypes=["bucket"])
    assert bucket, "filtering on service s3 and resource type 'bucket' returned no templates"
    other = sorted({(t.get("service"), t.get("resourceType")) for t in bucket} - {("s3", "bucket")})
    assert not other, f"the s3/bucket filter also returned templates for {other!r}"

    at_limit = _templates(logs, service="s3", resourceTypes=[_AT_LIMIT])
    assert at_limit == [], (
        f"a 255-character resource type matched {len(at_limit)} templates, expected none: "
        f"{[t.get('resourceType') for t in at_limit]!r}"
    )

    got = _refusal(lambda: logs.describe_configuration_templates(
        service="s3", resourceTypes=[_OVER_LIMIT]
    ))
    assert got == (
        "ValidationException",
        _MEMBER_CONSTRAINTS,
    ), f"a 256-character resource type was refused with {got!r}"

    got = _refusal(lambda: logs.describe_configuration_templates(service="s3", resourceTypes=[""]))
    assert got == (
        "ValidationException",
        _MEMBER_CONSTRAINTS,
    ), f"an empty resource type was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
