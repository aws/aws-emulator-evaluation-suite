"""connector-put-nonexistent-azure-tenant-rejected."""
from __future__ import annotations

import uuid

from behavioral_harness import tags

CHECK = "connector-put-nonexistent-azure-tenant-rejected"
GROUP = "representation"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with a GUID-shaped Azure tenant and client that do not exist fails with
    ValidationException naming the Azure credential verification, and creates no connector."""
    cfg = ctx.client("config")

    tenant_identifier = str(uuid.uuid4())
    client_identifier = str(uuid.uuid4())

    before = len(cfg.list_connectors().get("ConnectorSummaries", []))

    try:
        resp = cfg.put_connector(
            ConnectorConfiguration={
                "azure": {
                    "tenantIdentifier": tenant_identifier,
                    "clientIdentifier": client_identifier,
                }
            }
        )
    except Exception as exc:  # noqa: BLE001 - we assert the specific AWS error code below
        code = exc.response.get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
        message = exc.response.get("Error", {}).get("Message", "") if hasattr(exc, "response") else ""
        assert code == "ValidationException", (
            f"expected ValidationException for a non-existent Azure tenant, got {code!r}: {exc}"
        )
        # A syntactically malformed (non-GUID) identifier is ALSO rejected with ValidationException,
        # so the code alone cannot distinguish "rejected for being malformed" from "rejected because
        # AWS actually tried, and failed, to verify a well-formed-but-fake tenant" -- the message is
        # what pins the live-credential-check semantics this check claims.
        assert "verify Azure credentials" in message, (
            f"expected the live-credential-verification message for a well-formed but "
            f"non-existent Azure tenant, got {message!r}"
        )
        after = len(cfg.list_connectors().get("ConnectorSummaries", []))
        assert after == before, (
            f"rejected PutConnector must not create a connector: before={before}, after={after}"
        )
        return

    # If AWS ever accepts this fabricated tenant (unexpected), clean it up and fail loudly --
    # the whole point of this check is that non-existent tenants must be rejected.
    arn = resp["Arn"]
    ctx.on_cleanup(lambda: cfg.delete_connector(Arn=arn))
    raise AssertionError(
        f"PutConnector accepted a fabricated, non-existent Azure tenant {tenant_identifier!r} "
        "without live credential verification"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
