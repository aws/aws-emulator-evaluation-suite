"""consent-popup-close-label-over-twenty-characters-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "consent-popup-close-label-over-twenty-characters-rejected"
GROUP = "network-settings"
SERVICES = ["wickr"]

# Wickr is served from us-east-1 and not from every Region a run may target.
_REGION = "us-east-1"
_LABEL_AT_LIMIT = "Close this notice ok"
_LABEL_OVER_LIMIT = _LABEL_AT_LIMIT + "!"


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


def _popup(wickr, network_id: str) -> dict | None:
    """The stored consent popup document, or None while the network has none of its own."""
    for setting in wickr.get_network_settings(networkId=network_id)["settings"]:
        if setting["optionName"] == "consentPopup" and setting["value"] not in (None, "null"):
            return json.loads(setting["value"])
    return None


def _popup_request(label: str) -> dict:
    return {
        "consentPopup": {
            "enabled": True,
            "header": "Retention notice",
            "content": "Conversations on this network follow the retention policy.",
            "closeButtonLabel": label,
        }
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A consent popup close button label is at most 20 characters: 20 is stored and read back,
    21 is refused with BadRequestException and the stored 20-character label stays in place.

    Reference: https://docs.aws.amazon.com/wickr/latest/APIReference/API_ConsentPopupConfig.html
    """
    assert len(_LABEL_AT_LIMIT) == 20 and len(_LABEL_OVER_LIMIT) == 21
    wickr = ctx.client("wickr", region=_REGION)
    network_name = ctx.unique_name("sim2real")[:20]

    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))
    assert re.fullmatch(r"[0-9]{8}", network_id), (
        f"expected an eight-digit network id, got one of length {len(network_id)}"
    )

    wickr.update_network_settings(networkId=network_id, settings=_popup_request(_LABEL_AT_LIMIT))
    stored = None
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        stored = _popup(wickr, network_id)
        if stored and stored.get("closeButtonLabel") == _LABEL_AT_LIMIT:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the 20-character label never read back; stored popup {stored!r}")
        time.sleep(2)
    assert stored["enabled"] is True, f"expected the stored popup enabled, got {stored!r}"

    got = _refusal(
        lambda: wickr.update_network_settings(
            networkId=network_id, settings=_popup_request(_LABEL_OVER_LIMIT)
        )
    )
    assert got == (400, "BadRequestException", "Invalid request body"), (
        f"expected BadRequestException 'Invalid request body' for a 21-character label, got {got!r}"
    )

    hold_until = time.monotonic() + 10.0
    while True:
        after = _popup(wickr, network_id)
        assert after and after.get("closeButtonLabel") == _LABEL_AT_LIMIT, (
            f"the refused update changed the stored popup to {after!r}"
        )
        if time.monotonic() > hold_until:
            break
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
