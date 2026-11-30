"""direct-message-payload-over-ceiling-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-message-payload-over-ceiling-rejected"
GROUP = "direct-message"
SERVICES = ["iot-data"]

# The MQTT message ceiling, in bytes; a payload of exactly this size is within it.
_CEILING = 128 * 1024
_ABSENT_CLIENT = "The client ID is not found. Verify that the client is connected and try again"


def _refusal(fn) -> tuple[str, str, int]:
    """The (code, message, HTTP status) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"SendDirectMessage was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SendDirectMessage refuses a payload one byte over the 128 KiB MQTT ceiling as too large,
    before any client lookup, while a payload of exactly 128 KiB passes the size check.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdata_SendDirectMessage.html
    """
    iot_data = ctx.client("iot-data")
    client_id = ctx.unique_name("sim2real-behav-dm-")
    topic = ctx.unique_name("sim2real-behav-dm-topic-")

    at_ceiling = b"a" * _CEILING
    over_ceiling = at_ceiling + b"b"
    assert len(over_ceiling) == _CEILING + 1, f"payload built at {len(over_ceiling)} bytes"

    # Legal neighbour: the size check passes, so the request reaches the client lookup,
    # which reports that this never-connected client is absent.
    code, message, status = _refusal(lambda: iot_data.send_direct_message(
        clientId=client_id, topic=topic, payload=at_ceiling))
    assert (code, status) == ("ResourceNotFoundException", 404), (
        f"a {_CEILING}-byte payload must pass the size check and reach the client lookup "
        f"(ResourceNotFoundException / 404), got {code!r} / {status!r}: {message!r}")
    assert message == _ABSENT_CLIENT, (
        f"the client lookup for a never-connected client returned message {message!r}")

    code, message, status = _refusal(lambda: iot_data.send_direct_message(
        clientId=client_id, topic=topic, payload=over_ceiling))
    assert (code, status) == ("RequestEntityTooLargeException", 413), (
        f"a {_CEILING + 1}-byte payload must be refused as RequestEntityTooLargeException / 413, "
        f"got {code!r} / {status!r}: {message!r}")
    assert message == f"payload larger than {_CEILING} bytes", (
        f"the oversize refusal returned message {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
