"""connector-lifecycle-create-active-delete."""
from __future__ import annotations

import uuid

from behavioral_harness import tags

CHECK = "connector-lifecycle-create-active-delete"
GROUP = "error-semantics"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with a well-formed but unverifiable Azure tenant fails with ValidationException
    "Unable to verify Azure credentials for the provided tenant configuration.", and ListConnectors
    returns the same connectors before and after."""
    config = ctx.client("config")

    # Positive control: the connector API itself is reachable and healthy,
    # independent of whether PutConnector's own verification succeeds.
    before = config.list_connectors().get("ConnectorSummaries", [])

    connector_config = {
        "azure": {
            "clientIdentifier": str(uuid.uuid4()),
            "tenantIdentifier": str(uuid.uuid4()),
        }
    }
    try:
        config.put_connector(ConnectorConfiguration=connector_config)
    except Exception as exc:  # noqa: BLE001
        response = getattr(exc, "response", None)
        if response is None:
            raise
        error = response.get("Error", {})
        code = error.get("Code")
        message = error.get("Message", "")
    else:
        raise AssertionError(
            "PutConnector accepted a fabricated Azure tenant/client identifier pair "
            "with no real Azure AD behind it; real AWS live-verifies these and "
            "rejects them, so acceptance here is a fidelity divergence."
        )

    assert code == "ValidationException", (
        "expected ValidationException for an unverifiable Azure tenant, got %r "
        "(message=%r)" % (code, message)
    )
    assert message == "Unable to verify Azure credentials for the provided tenant configuration.", (
        "expected the Azure-credential-verification message, got %r" % message
    )

    after = config.list_connectors().get("ConnectorSummaries", [])
    assert after == before, (
        "ListConnectors changed after a rejected PutConnector: before=%r after=%r"
        % (before, after)
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
