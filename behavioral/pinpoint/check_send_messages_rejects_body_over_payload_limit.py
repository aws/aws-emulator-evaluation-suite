"""send-messages-rejects-body-over-payload-limit."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-messages-rejects-body-over-payload-limit"
GROUP = "messaging"
SERVICES = ["pinpoint"]

_TOKEN = "sim2real-device-token-0001"
_ACCEPTED_PAD = 6_000_000
_REFUSED_PAD = 11_000_000


def _drop(undo, *gone: str):
    """Run ``undo`` at cleanup; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _request(pad: int) -> dict:
    """An APNS message to one raw token, its Context carrying ``pad`` bytes of filler."""
    return {
        "Addresses": {_TOKEN: {"ChannelType": "APNS"}},
        "Context": {"filler": "x" * pad},
        "MessageConfiguration": {
            "APNSMessage": {"Title": "Order update", "Body": "Your order shipped", "Action": "OPEN_APP"}
        },
    }


def _refusal(fn) -> tuple[str, str, int]:
    """The (code, message, status) ``fn`` is refused with; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code", ""), err.get("Message", ""), status
    raise AssertionError(f"an oversized SendMessages body was accepted: {got.get('MessageResponse')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """SendMessages takes a 6 MB body and answers per address, but refuses an 11 MB body with
    HTTP 413 naming a content-length limit in bytes, and the app keeps serving sends.

    Reference: https://docs.aws.amazon.com/pinpoint/latest/developerguide/quotas.html
    """
    pp = ctx.client("pinpoint")
    app = pp.create_app(
        CreateApplicationRequest={
            "Name": ctx.unique_name("sim2real-behav-pp-size-"),
            "tags": {"sim2real": CHECK},
        }
    )["ApplicationResponse"]
    app_id = app["Id"]
    ctx.on_cleanup(_drop(lambda a=app_id: pp.delete_app(ApplicationId=a), "NotFoundException"))

    ok = pp.send_messages(ApplicationId=app_id, MessageRequest=_request(_ACCEPTED_PAD))["MessageResponse"]
    assert ok["ApplicationId"] == app_id, f"accepted send answered for app {ok.get('ApplicationId')!r}"
    result = ok.get("Result") or {}
    assert set(result) == {_TOKEN}, f"accepted send reported addresses {sorted(result)!r}"
    assert result[_TOKEN]["DeliveryStatus"] == "PERMANENT_FAILURE", (
        f"an address with no APNS channel reported {result[_TOKEN]!r}"
    )
    assert result[_TOKEN]["StatusMessage"] == (
        f"APNS channel not found. Please enable the APNS channel for this application {app_id}."
    ), f"per-address status message was {result[_TOKEN].get('StatusMessage')!r}"

    got = _refusal(lambda: pp.send_messages(ApplicationId=app_id, MessageRequest=_request(_REFUSED_PAD)))
    # The front door answers before the operation runs, so the refusal carries no modelled error type.
    code, message, status = got
    assert (code, status) == ("413", 413), f"an oversized body was refused with {got!r}"
    assert re.fullmatch(r"HTTP content length exceeded \d+ bytes\.", message), (
        f"an oversized body was refused with message {message!r}"
    )

    still = pp.get_app(ApplicationId=app_id)["ApplicationResponse"]
    assert still["Id"] == app_id, f"the application read back as {still.get('Id')!r} after the refusal"
    again = pp.send_messages(ApplicationId=app_id, MessageRequest=_request(16))["MessageResponse"]
    assert set(again.get("Result") or {}) == {_TOKEN}, (
        f"a small send after the refusal reported {sorted(again.get('Result') or {})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
