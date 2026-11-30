"""otp-send-oversized-request-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otp-send-oversized-request-rejected"
GROUP = "request-size"
SERVICES = ["pinpoint"]

_DESTINATION = "+12065550161"
_ORIGINATION = "+12065550162"
# The request front door caps the HTTP content length at 10 MiB.
_LIMIT_BYTES = 10 * 1024 * 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """HTTP status, error code and message of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"request over the size limit was accepted: {result!r}")


def _otp_request(reference: str, body_bytes: int) -> dict:
    """OTP parameters whose JSON body is exactly ``body_bytes`` long, padded through EntityId."""
    params = {
        "BrandName": "ExampleCorp",
        "Channel": "SMS",
        "DestinationIdentity": _DESTINATION,
        "OriginationIdentity": _ORIGINATION,
        "ReferenceId": reference,
        "EntityId": "",
    }
    params["EntityId"] = "e" * (body_bytes - len(json.dumps(params)))
    return params


def _assert_answered_per_destination(resp: dict, label: str) -> None:
    result = resp["MessageResponse"].get("Result")
    assert isinstance(result, dict) and set(result) == {_DESTINATION}, (
        f"{label}: Result keys were {sorted(result or {})!r}, expected only the destination"
    )
    entry = result[_DESTINATION]
    got = (entry.get("DeliveryStatus"), entry.get("StatusCode"))
    assert got == ("PERMANENT_FAILURE", 400), (
        f"{label}: per-destination outcome was {got!r}, expected PERMANENT_FAILURE/400 "
        f"for an origination number the account does not own"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SendOTPMessage takes a request body of exactly 10 MiB and refuses one byte more with HTTP 413
    naming the content-length cap, and the app keeps answering normal OTP sends afterwards.
    """
    pp = ctx.client("pinpoint")
    sent: list[int] = []

    def _record_length(request, **_):
        sent.append(len(request.body or b""))

    pp.meta.events.register("before-send.pinpoint.SendOTPMessage", _record_length)

    app = pp.create_app(CreateApplicationRequest={
        "Name": ctx.unique_name("sim2real-otp-size-"), "tags": {"sim2real": CHECK},
    })["ApplicationResponse"]["Id"]
    ctx.on_cleanup(_teardown(lambda a=app: pp.delete_app(ApplicationId=a), "NotFoundException"))

    reference = ctx.unique_name("ref-")

    at_limit = pp.send_otp_message(
        ApplicationId=app,
        SendOTPMessageRequestParameters=_otp_request(reference, _LIMIT_BYTES),
    )
    assert sent[-1] == _LIMIT_BYTES, f"at-limit body was {sent[-1]} bytes, not {_LIMIT_BYTES}"
    _assert_answered_per_destination(at_limit, "body at the limit")

    got = _refusal(lambda: pp.send_otp_message(
        ApplicationId=app,
        SendOTPMessageRequestParameters=_otp_request(reference, _LIMIT_BYTES + 1),
    ))
    assert sent[-1] == _LIMIT_BYTES + 1, f"over-limit body was {sent[-1]} bytes"
    # The refusal carries no modelled error type, so the SDK reports the HTTP status as the code.
    expected = (413, "413", f"HTTP content length exceeded {_LIMIT_BYTES} bytes.")
    assert got == expected, f"a body one byte over the limit answered {got!r}, expected {expected!r}"

    after = pp.send_otp_message(
        ApplicationId=app, SendOTPMessageRequestParameters=_otp_request(reference, 1024),
    )
    _assert_answered_per_destination(after, "small request after the refusal")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
