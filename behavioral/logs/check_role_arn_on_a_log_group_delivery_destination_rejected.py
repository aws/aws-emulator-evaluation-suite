"""role-arn-on-a-log-group-delivery-destination-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-arn-on-a-log-group-delivery-destination-rejected"
GROUP = "vended-delivery"
SERVICES = ["logs"]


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

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """roleArn belongs to X-Ray trace destinations only: a log group delivery destination that
    names one is refused with ValidationException, and the same put without it is stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDeliveryDestination.html
    """
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-rld-")
    group = f"{stem}-group"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    config = {"destinationResourceArn": group_arn}
    dest = f"{stem}-dest"
    # Never created: the request is refused before any role is read.
    role = f"arn:aws:iam::{ctx.account}:role/{stem}-delivery"

    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=dest),
                             "ResourceNotFoundException"))
    got = _refused(lambda: logs.put_delivery_destination(
        name=dest, deliveryDestinationConfiguration=config, roleArn=role,
        tags={"sim2real": CHECK}))
    assert got == ("ValidationException", "roleArn is only supported for XRAY delivery destinations."), (
        f"a log group destination with a roleArn answered {got!r}")
    absent = _refused(lambda: logs.get_delivery_destination(name=dest))
    assert absent == ("ResourceNotFoundException",
                      "Requested Delivery Destination does not exist in this account."), (
        f"reading the refused destination answered {absent!r}")

    made = logs.put_delivery_destination(name=dest, deliveryDestinationConfiguration=config,
                                         tags={"sim2real": CHECK})["deliveryDestination"]
    assert made["name"] == dest, f"the put without roleArn answered {made!r}"
    read = _read_back(logs, dest)
    stored = (read["deliveryDestinationType"],
              read["deliveryDestinationConfiguration"]["destinationResourceArn"])
    assert stored == ("CWL", group_arn), (
        f"the stored destination reads {stored[0]!r} with target of length {len(stored[1])}")
    assert "roleArn" not in read, "the stored log group destination carries a roleArn"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
