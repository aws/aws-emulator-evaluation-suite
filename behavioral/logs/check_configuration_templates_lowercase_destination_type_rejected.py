"""configuration-templates-lowercase-destination-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-templates-lowercase-destination-type-rejected"
GROUP = "delivery"
SERVICES = ["logs"]


def _templates(logs, destination_type: str) -> list:
    pages = logs.get_paginator("describe_configuration_templates").paginate(
        deliveryDestinationTypes=[destination_type], PaginationConfig={"PageSize": 50}
    )
    return [t for page in pages for t in page["configurationTemplates"]]


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The deliveryDestinationTypes filter takes the exact enum tokens: S3 and XRAY each return only
    templates of that type, and the lowercase spelling s3 is refused rather than matched.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeConfigurationTemplates.html
    """
    logs = ctx.client("logs")

    for wanted in ("S3", "XRAY"):
        found = _templates(logs, wanted)
        assert found, f"filtering on {wanted!r} returned no configuration templates"
        other = sorted({t["deliveryDestinationType"] for t in found} - {wanted})
        assert not other, f"filtering on {wanted!r} also returned templates of types {other!r}"

    got = _refusal(lambda: logs.describe_configuration_templates(deliveryDestinationTypes=["s3"]))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'deliveryDestinationTypes' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must satisfy enum value set: "
        "[S3, FH, XRAY, CWL]]",
    ), f"the lowercase destination type s3 was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
