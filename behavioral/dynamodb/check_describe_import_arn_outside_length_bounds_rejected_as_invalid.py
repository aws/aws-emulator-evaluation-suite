"""describe-import-arn-outside-length-bounds-rejected-as-invalid."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-import-arn-outside-length-bounds-rejected-as-invalid"
GROUP = "imports"
SERVICES = ["dynamodb"]

_INVALID = ("ValidationException", "Invalid Import ARN")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected DescribeImport to be refused, but it answered {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeImport answers a well-formed ARN of a missing import with ImportNotFoundException, and
    refuses a 36-character or a 1025-character ImportArn as an invalid import ARN, not by length.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-imparn-")
    head = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}/import/"

    missing = head + "01700000000000-a1b2c3d4"
    got = _refusal(lambda: ddb.describe_import(ImportArn=missing))
    assert got == (
        "ImportNotFoundException",
        f"Import not found: Import with arn: {missing} doesn't exist",
    ), f"a well-formed ARN of an import that never ran was answered {got!r}"

    too_long = head + "0" * (1025 - len(head))
    assert len(too_long) == 1025, f"built an ARN of {len(too_long)} characters"
    got = _refusal(lambda: ddb.describe_import(ImportArn=too_long))
    assert got == _INVALID, f"a 1025-character import ARN was answered {got!r}"

    too_short = "arn:aws:dynamodb:" + "9" * 19
    assert len(too_short) == 36, f"built a value of {len(too_short)} characters"
    # The SDK refuses a value under the modeled minimum before sending it; send it as written.
    unvalidated = ctx.client("dynamodb", config=Config(parameter_validation=False))
    got = _refusal(lambda: unvalidated.describe_import(ImportArn=too_short))
    assert got == _INVALID, f"a 36-character import ARN was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
