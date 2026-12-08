"""invoke-assistant-uppercase-conversation-id-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-assistant-uppercase-conversation-id-rejected"
GROUP = "validation"
SERVICES = ["iotsitewise"]

_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PREFIX = "1 validation error detected: Value '"
_SUFFIX = (
    "' at 'conversationId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: " + _PATTERN
)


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
    """A conversation ID in upper-case hex is refused with InvalidRequestException quoting the
    lowercase pattern, and the same UUID in lowercase then opens a conversation under that ID.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_InvokeAssistant.html
    """
    sw = ctx.client("iotsitewise")
    lower = str(uuid.uuid4())
    upper = lower.upper()

    status, code, message = _refusal(lambda: sw.invoke_assistant(message="Hello.", conversationId=upper))
    assert (status, code) == (400, "InvalidRequestException"), (
        f"an upper-case conversation ID was answered {status} {code}, expected 400 InvalidRequestException"
    )
    assert message.startswith(_PREFIX) and message.endswith(_SUFFIX), (
        f"the refusal message {message!r} is not the conversationId pattern constraint"
    )
    quoted = message[len(_PREFIX):-len(_SUFFIX)]
    assert quoted == upper, f"the refusal quoted {quoted!r}, not the value sent"

    resp = sw.invoke_assistant(message="Hello.", conversationId=lower)
    assert resp["conversationId"] == lower, (
        f"the lowercase ID opened conversation {resp['conversationId']!r}, not {lower!r}"
    )
    kinds = [k for event in resp["body"] for k in event]
    assert "output" in kinds, f"the lowercase ID's stream carried kinds {kinds!r}, no output"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
