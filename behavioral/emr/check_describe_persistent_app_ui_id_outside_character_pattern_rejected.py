"""describe-persistent-app-ui-id-outside-character-pattern-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-persistent-app-ui-id-outside-character-pattern-rejected"
GROUP = "persistent-app-ui"
SERVICES = ["emr"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _quoted_as_invalid(ui_id: str) -> str:
    # The refusal names the id with its two-character prefix written as "j-".
    return f"persistentAppUIId 'j-{ui_id[2:]}' is not valid."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribePersistentAppUI refuses an id with a character outside its pattern as not valid,
    while an id of allowed characters is looked up and reported as not existing.
    """
    emr = ctx.client("emr")
    allowed = "p-5NHW8QKZ3TRMB"
    with_control = "p-5NHW8Q\x02Z3TRMB"
    with_noncharacter = "p-5NHW8QKZ3TRM\uffff"

    code, msg = _refusal(lambda: emr.describe_persistent_app_ui(PersistentAppUIId=allowed))
    assert code == "InvalidRequestException", f"allowed id answered {code!r}: {msg!r}"
    head = (
        f"PersistentAppUI with ID '{allowed}' does not exist (Service: EMRProfilers; "
        "Status Code: 400; Error Code: InvalidRequestException; Request ID: "
    )
    tail = "; Proxy: null)"
    assert msg.startswith(head) and msg.endswith(tail), f"allowed id message was {msg!r}"
    request_id = msg[len(head):-len(tail)]
    assert _UUID.fullmatch(request_id), f"request id in the message is {request_id!r}"

    for bad in (with_control, with_noncharacter):
        code, msg = _refusal(lambda b=bad: emr.describe_persistent_app_ui(PersistentAppUIId=b))
        assert code == "ValidationException", f"id {bad!r} answered {code!r}: {msg!r}"
        assert msg == _quoted_as_invalid(bad), f"id {bad!r} was refused with {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
