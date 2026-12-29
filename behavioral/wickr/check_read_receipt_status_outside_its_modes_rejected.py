"""read-receipt-status-outside-its-modes-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-receipt-status-outside-its-modes-rejected"
GROUP = "network-settings"
SERVICES = ["wickr"]

# Wickr is served from us-east-1 and not from every Region a run may target.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _status(wickr, network_id: str):
    for setting in wickr.get_network_settings(networkId=network_id)["settings"]:
        if setting["optionName"] == "readReceiptConfig.status":
            return setting["value"]
    return None


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A read receipt status outside DISABLED, ENABLED and FORCE_ENABLED is refused with
    BadRequestException, and the mode ENABLED set just before it stays stored.

    Reference: https://docs.aws.amazon.com/wickr/latest/APIReference/API_ReadReceiptConfig.html
    """
    wickr = ctx.client("wickr", region=_REGION)
    network_name = ctx.unique_name("sim2real")[:20]

    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))
    assert re.fullmatch(r"[0-9]{8}", network_id), (
        f"expected an eight-digit network id, got one of length {len(network_id)}"
    )

    wickr.update_network_settings(
        networkId=network_id, settings={"readReceiptConfig": {"status": "ENABLED"}}
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while (stored := _status(wickr, network_id)) != "1":
        if time.monotonic() > deadline:
            raise AssertionError(f"ENABLED never read back as mode 1; last read {stored!r}")
        time.sleep(2)

    got = _refusal(
        lambda: wickr.update_network_settings(
            networkId=network_id, settings={"readReceiptConfig": {"status": "ALWAYS"}}
        )
    )
    assert got == (400, "BadRequestException", "Invalid request body"), (
        f"expected BadRequestException 'Invalid request body' for status ALWAYS, got {got!r}"
    )

    hold_until = time.monotonic() + 10.0
    while True:
        after = _status(wickr, network_id)
        assert after == "1", f"the refused status changed the stored mode to {after!r}"
        if time.monotonic() > hold_until:
            break
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
