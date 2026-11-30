"""connector-lifecycle-create-get-delete-404."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connector-lifecycle-create-get-delete-404"
GROUP = "error-semantics"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with a well-formed but unverifiable Azure tenant fails with ValidationException
    "Unable to verify Azure credentials for the provided tenant configuration.", and ListConnectors
    returns as many connectors before as after."""
    config = ctx.client("config")

    # Positive control: prove the connector API family and this account's credentials are
    # otherwise healthy, since PutConnector(azure) itself can never succeed here to serve as
    # its own control (see docstring).
    before = config.list_connectors()["ConnectorSummaries"]

    # tenantIdentifier/clientIdentifier are external Azure AD identifiers, not AWS resource
    # names -- real AWS rejects a "sim2real-" prefixed value with ValidationException
    # ("Invalid tenant identifier"), so these stay bare GUIDs (no sim2real- prefix).
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())

    try:
        config.put_connector(
            ConnectorConfiguration={
                "azure": {"tenantIdentifier": tenant_id, "clientIdentifier": client_id}
            }
        )
    except ClientError as err:
        code = err.response["Error"]["Code"]
        message = err.response["Error"]["Message"]
        assert code == "ValidationException", (
            f"expected ValidationException (Azure AD verification failure), got {code}: {message}"
        )
        assert message == "Unable to verify Azure credentials for the provided tenant configuration.", (
            "expected a message naming the Azure-credential-verification failure specifically "
            f"(not a generic validation or permissions failure), got: {message!r}"
        )
    else:
        raise AssertionError(
            "PutConnector(azure) succeeded with a fabricated tenant/client identifier -- real "
            "AWS verifies these against Azure AD and should have rejected them"
        )

    after = config.list_connectors()["ConnectorSummaries"]
    assert len(after) == len(before), (
        f"PutConnector(azure) was rejected but the connector count changed anyway: "
        f"before={len(before)} after={len(after)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
