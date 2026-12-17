"""persistent-app-ui-presigned-url-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "persistent-app-ui-presigned-url-type-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["emr"]

# A well-formed persistent UI id that no account ever minted.
_UNKNOWN_UI = "p-7Q4ZK2M9W1RXT"
_TYPE_REFUSAL = ("ValidationException", "PersistentAppUIType is not valid.")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PersistentAppUIType outside SHS, TEZ and YTS, a listed value in another case included,
    is refused before any lookup, while each listed value passes and meets the unknown-id lookup.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_GetPersistentAppUIPresignedURL.html
    """
    emr = ctx.client("emr")

    # The legal neighbours: every listed type gets past validation to the lookup, which an
    # id nobody created fails; the message carries a per-call request id between its ends.
    head = (
        f"PersistentAppUI with ID '{_UNKNOWN_UI}' does not exist (Service: EMRProfilers; "
        "Status Code: 400; Error Code: InvalidRequestException; Request ID: "
    )
    tail = "; Proxy: null)"
    for ui_type in ("SHS", "TEZ", "YTS"):
        code, message = _refusal(lambda t=ui_type: emr.get_persistent_app_ui_presigned_url(
            PersistentAppUIId=_UNKNOWN_UI, PersistentAppUIType=t))
        assert code == "InvalidRequestException", (
            f"type {ui_type!r} on an unknown id: expected InvalidRequestException, got {code!r}"
        )
        assert message.startswith(head) and message.endswith(tail), (
            f"type {ui_type!r} on an unknown id gave message {message!r}"
        )
        request_id = message[len(head):-len(tail)]
        assert len(request_id) == 36 and request_id.count("-") == 4, (
            f"the not-found message embeds {request_id!r} where a request id belongs"
        )

    for ui_type in ("SPARK", "shs"):
        got = _refusal(lambda t=ui_type: emr.get_persistent_app_ui_presigned_url(
            PersistentAppUIId=_UNKNOWN_UI, PersistentAppUIType=t))
        assert got == _TYPE_REFUSAL, (
            f"type {ui_type!r} outside the enum gave {got!r}, expected {_TYPE_REFUSAL!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
