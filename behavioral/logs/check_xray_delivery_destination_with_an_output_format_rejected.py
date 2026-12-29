"""xray-delivery-destination-with-an-output-format-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "xray-delivery-destination-with-an-output-format-rejected"
GROUP = "vended-delivery"
SERVICES = ["logs"]

_MISSING = ("ResourceNotFoundException",
            "Requested Delivery Destination does not exist in this account.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _own_destinations(logs, stem: str) -> dict:
    """``{name: type}`` of the delivery destinations whose names start with ``stem``."""
    out = {}
    for page in logs.get_paginator("describe_delivery_destinations").paginate():
        for d in page["deliveryDestinations"]:
            if d["name"].startswith(stem):
                out[d["name"]] = d.get("deliveryDestinationType")
    return out


def _read_back(logs, name: str) -> dict:
    """GetDeliveryDestination, retried while a just-put destination is not yet visible."""
    pause = 1.0
    for attempt in range(8):
        try:
            return logs.get_delivery_destination(name=name)["deliveryDestination"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An X-Ray trace delivery destination takes no output format: PutDeliveryDestination with
    XRAY and outputFormat is refused with ValidationException and stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDeliveryDestination.html
    """
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-xrf-")
    bare, formatted = f"{stem}-bare", f"{stem}-fmt"
    prefix = f"arn:aws:logs:{ctx.region}:{ctx.account}:delivery-destination:"

    made = logs.put_delivery_destination(name=bare, deliveryDestinationType="XRAY",
                                         tags={"sim2real": CHECK})["deliveryDestination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=bare),
                             "ResourceNotFoundException"))
    assert made["arn"] == f"{prefix}{bare}", (
        f"the X-Ray destination ARN reads {made['arn'].replace(ctx.account, '<account>')!r}")
    read = _read_back(logs, bare)
    assert read["deliveryDestinationType"] == "XRAY", f"the X-Ray destination reads {read!r}"
    target = read.get("deliveryDestinationConfiguration", {}).get("destinationResourceArn", "")
    assert target == "", f"an X-Ray destination names a resource: {target!r}"
    assert "outputFormat" not in read, f"an X-Ray destination carries {read['outputFormat']!r}"

    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=formatted),
                             "ResourceNotFoundException"))
    got = _refused(lambda: logs.put_delivery_destination(
        name=formatted, deliveryDestinationType="XRAY", outputFormat="json",
        tags={"sim2real": CHECK}))
    assert got == ("ValidationException",
                   "XRay delivery destination does not support any output format."), (
        f"XRAY with outputFormat json answered {got!r}")
    absent = _refused(lambda: logs.get_delivery_destination(name=formatted))
    assert absent == _MISSING, f"reading the refused destination answered {absent!r}"

    again = logs.put_delivery_destination(name=formatted, deliveryDestinationType="XRAY",
                                          tags={"sim2real": CHECK})["deliveryDestination"]
    assert (again["name"], again["deliveryDestinationType"]) == (formatted, "XRAY"), (
        f"the same put without outputFormat answered {again!r}")
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    while True:
        listed = _own_destinations(logs, stem)
        if listed == {bare: "XRAY", formatted: "XRAY"} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {bare: "XRAY", formatted: "XRAY"}, (
        f"destinations under the run's prefix: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
