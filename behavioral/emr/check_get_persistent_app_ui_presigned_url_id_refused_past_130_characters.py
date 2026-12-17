"""get-persistent-app-ui-presigned-url-id-refused-past-130-characters."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-persistent-app-ui-presigned-url-id-refused-past-130-characters"
GROUP = "persistent-app-ui"
SERVICES = ["emr"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TAIL = "; Proxy: null)"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _assert_not_found(code: str, msg: str, ui_id: str, what: str) -> None:
    """The lookup miss names the id and wraps a per-call request id."""
    head = (
        f"PersistentAppUI with ID '{ui_id}' does not exist (Service: EMRProfilers; "
        "Status Code: 400; Error Code: InvalidRequestException; Request ID: "
    )
    assert code == "InvalidRequestException", f"{what} answered {code!r}: {msg!r}"
    assert msg.startswith(head) and msg.endswith(_TAIL), f"{what} was answered with {msg!r}"
    request_id = msg[len(head):-len(_TAIL)]
    assert _UUID.fullmatch(request_id), f"{what}: request id in the message is {request_id!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetPersistentAppUIPresignedURL looks up an app UI id of 130 characters but refuses one of
    131, 256 or 257 as not valid; an ApplicationId of 256 or 257 characters is not refused.
    """
    emr = ctx.client("emr")

    def presign(ui_id: str, **extra):
        return lambda: emr.get_persistent_app_ui_presigned_url(
            PersistentAppUIId=ui_id, PersistentAppUIType="SHS", **extra
        )

    at_edge = "p-" + "H" * 128
    code, msg = _refusal(presign(at_edge))
    _assert_not_found(code, msg, at_edge, "130-char id")

    for length in (131, 256, 257):
        ui_id = "p-" + "H" * (length - 2)
        code, msg = _refusal(presign(ui_id))
        assert code == "ValidationException", f"{length}-char id answered {code!r}: {msg!r}"
        # The refusal names the id with its two-character prefix written as "j-".
        expected = f"persistentAppUIId 'j-{ui_id[2:]}' is not valid."
        assert msg == expected, f"{length}-char id was refused with {msg!r}"

    short_ui = "p-" + "H" * 13
    for length in (256, 257):
        app_id = "application_" + "4" * (length - 12)
        code, msg = _refusal(presign(short_ui, ApplicationId=app_id))
        _assert_not_found(code, msg, short_ui, f"{length}-char ApplicationId")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
