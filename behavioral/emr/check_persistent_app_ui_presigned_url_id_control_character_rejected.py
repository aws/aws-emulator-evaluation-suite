"""persistent-app-ui-presigned-url-id-control-character-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "persistent-app-ui-presigned-url-id-control-character-rejected"
GROUP = "validation"
SERVICES = ["emr"]

# A well-formed persistent UI id that no account ever minted.
_UNKNOWN_UI = "p-5H8VN3C6JD2LP"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _assert_not_found(got: tuple[str, str], what: str) -> None:
    """The unknown-id lookup refusal, whose message holds a per-call request id."""
    head = (
        f"PersistentAppUI with ID '{_UNKNOWN_UI}' does not exist (Service: EMRProfilers; "
        "Status Code: 400; Error Code: InvalidRequestException; Request ID: "
    )
    tail = "; Proxy: null)"
    code, message = got
    assert code == "InvalidRequestException", f"{what}: expected InvalidRequestException, got {code!r}"
    assert message.startswith(head) and message.endswith(tail), f"{what}: message {message!r}"
    request_id = message[len(head):-len(tail)]
    assert len(request_id) == 36 and request_id.count("-") == 4, (
        f"{what}: the message embeds {request_id!r} where a request id belongs"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PersistentAppUIId carrying a control character, or a tab the member pattern allows, fails
    the id-form check, which echoes it with a j- prefix; the bare id reaches the lookup, and that
    lookup precedes ApplicationId, so a control character there meets the unknown-id refusal.
    """
    emr = ctx.client("emr")

    def presign(ui_id: str, **extra):
        return lambda: emr.get_persistent_app_ui_presigned_url(
            PersistentAppUIId=ui_id, PersistentAppUIType="SHS", **extra)

    # The legal neighbour: the bare id passes validation and fails only the lookup.
    _assert_not_found(_refusal(presign(_UNKNOWN_UI)), "the bare unknown id")

    echoed = "j-" + _UNKNOWN_UI[2:]
    for bad in ("\x01", "\t"):
        got = _refusal(presign(_UNKNOWN_UI + bad))
        expected = ("ValidationException", f"persistentAppUIId '{echoed}{bad}' is not valid.")
        assert got == expected, f"id ending in {bad!r} gave {got!r}, expected {expected!r}"

    _assert_not_found(
        _refusal(presign(_UNKNOWN_UI, ApplicationId="application_1700000000000_0001\x02")),
        "a control character in ApplicationId on an unknown id",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
