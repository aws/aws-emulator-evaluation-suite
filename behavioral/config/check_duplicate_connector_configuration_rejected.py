"""duplicate-connector-configuration-rejected."""
from __future__ import annotations

import uuid

from behavioral_harness import tags

CHECK = "duplicate-connector-configuration-rejected"
GROUP = "state-machine"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with an unverifiable Azure configuration fails with ValidationException and the exact
    Azure verification message, and ListConnectors returns the same connectors before and after."""
    config = ctx.client("config")

    # Positive control: ListConnectors succeeds, so a refusal below cannot be
    # confused with "this principal has no access to Config at all". Its result
    # also doubles as the effect-absent baseline.
    before = config.list_connectors().get("ConnectorSummaries", [])

    connector_config = {
        "azure": {
            "clientIdentifier": str(uuid.uuid4()),
            "tenantIdentifier": str(uuid.uuid4()),
        }
    }
    code, message = _error_code_and_message(
        lambda: config.put_connector(ConnectorConfiguration=connector_config)
    )
    assert code == "ValidationException", (
        f"expected PutConnector to refuse an unreachable Azure tenant/client "
        f"identifier pair with ValidationException, got {code!r} (message={message!r})"
    )
    assert message == _AZURE_REFUSAL, (
        f"expected the specific Azure-handshake refusal message, got message={message!r}"
    )

    # Effect absent: the refused call created nothing -- an independent read (not
    # the mutating call's own response) shows the connector list unchanged.
    after = config.list_connectors().get("ConnectorSummaries", [])
    assert after == before, (
        f"a refused PutConnector must not change the connector list: "
        f"before={before!r} after={after!r}"
    )


_AZURE_REFUSAL = "Unable to verify Azure credentials for the provided tenant configuration."


def _error_code_and_message(fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        response = getattr(exc, "response", None)
        if response is not None:
            error = response.get("Error", {})
            return error.get("Code"), error.get("Message", "")
        raise
    raise AssertionError("expected PutConnector to raise on an unreachable Azure tenant, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
