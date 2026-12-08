"""invoke-assistant-message-over-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-assistant-message-over-limit-rejected"
GROUP = "validation"
SERVICES = ["iotsitewise"]

_LIMIT = 10000


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


# sweep:never — InvokeAssistant bills a paid IoT SiteWise Assistant fee in the account; record it only attended
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data", "sweep:never")
def run(ctx) -> None:
    """A message of exactly 10000 characters opens a stream that answers, while 10001 characters
    is refused before any stream opens, with InvalidRequestException naming the length bound.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_InvokeAssistant.html
    """
    sw = ctx.client("iotsitewise")
    filler = "check "
    at_limit = (filler * (_LIMIT // len(filler) + 1))[:_LIMIT]
    assert len(at_limit) == _LIMIT, f"built a {len(at_limit)}-character message, wanted {_LIMIT}"

    kinds = [k for event in sw.invoke_assistant(message=at_limit)["body"] for k in event]
    assert "output" in kinds, f"a {_LIMIT}-character message streamed kinds {kinds!r}, no output"

    got = _refusal(lambda: sw.invoke_assistant(message=at_limit + "x"))
    want = (
        400,
        "InvalidRequestException",
        "1 validation error detected: Value at 'message' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    assert got == want, f"a {_LIMIT + 1}-character message was answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
