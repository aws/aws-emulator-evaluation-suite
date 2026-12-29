"""read-receipt-status-is-stored-as-its-mode-number."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-receipt-status-is-stored-as-its-mode-number"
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


def _settings(wickr, network_id: str) -> dict:
    return {
        s["optionName"]: (s["value"], s["type"])
        for s in wickr.get_network_settings(networkId=network_id)["settings"]
    }


def _read_until(ctx, wickr, network_id: str, want: str) -> dict:
    """Network settings once ``readReceiptConfig.status`` reads ``want``; raises at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        current = _settings(wickr, network_id)
        if current.get("readReceiptConfig.status", (None,))[0] == want:
            return current
        if time.monotonic() > deadline:
            raise AssertionError(
                f"readReceiptConfig.status never read {want!r}; last read "
                f"{current.get('readReceiptConfig.status')!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The read receipt mode set by name (DISABLED, ENABLED, FORCE_ENABLED) is read back from the
    network settings as its integer mode, typed int, and moving between modes leaves other settings.

    Reference: https://docs.aws.amazon.com/wickr/latest/APIReference/API_ReadReceiptConfig.html
    """
    wickr = ctx.client("wickr", region=_REGION)
    network_name = ctx.unique_name("sim2real")[:20]

    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))
    assert re.fullmatch(r"[0-9]{8}", network_id), (
        f"expected an eight-digit network id, got one of length {len(network_id)}"
    )

    initial = _settings(wickr, network_id)
    assert initial.get("readReceiptConfig.status") == ("0", "int"), (
        f"expected a new network's read receipt mode to default to 0, got "
        f"{initial.get('readReceiptConfig.status')!r}"
    )
    metrics_before = initial.get("enableClientMetrics")
    assert metrics_before is not None, f"enableClientMetrics missing from {sorted(initial)!r}"

    for mode, number in (("FORCE_ENABLED", "2"), ("ENABLED", "1"), ("DISABLED", "0")):
        wickr.update_network_settings(
            networkId=network_id, settings={"readReceiptConfig": {"status": mode}}
        )
        current = _read_until(ctx, wickr, network_id, number)
        assert current["readReceiptConfig.status"] == (number, "int"), (
            f"expected {mode} to read back as int {number}, got {current['readReceiptConfig.status']!r}"
        )
        assert current.get("enableClientMetrics", (None,))[0] == metrics_before[0], (
            f"setting read receipts to {mode} changed enableClientMetrics to "
            f"{current.get('enableClientMetrics')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
