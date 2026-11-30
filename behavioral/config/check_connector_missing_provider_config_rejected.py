"""connector-missing-provider-config-rejected."""
from __future__ import annotations

import uuid
from typing import Any

from behavioral_harness import tags

CHECK = "connector-missing-provider-config-rejected"
GROUP = "representation"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with an empty ConnectorConfiguration fails with ValidationException
    "ConnectorConfiguration must contain at least one provider", one with an unverifiable Azure tenant
    with the Azure verification message, and neither creates a connector."""
    cfg = ctx.client("config")
    marker_tag = [{"Key": "Name", "Value": ctx.unique_name("sim2real-behav-connector-")}]

    before = len(cfg.list_connectors().get("ConnectorSummaries", []))

    empty_code, empty_message = _error(
        ctx, cfg, lambda: cfg.put_connector(ConnectorConfiguration={}, Tags=marker_tag)
    )
    assert empty_code == "ValidationException", f"expected ValidationException, got {empty_code!r}"
    assert empty_message == "ConnectorConfiguration must contain at least one provider", (
        f"expected the missing-provider message, got {empty_message!r}"
    )

    # clientIdentifier/tenantIdentifier are validated server-side against the Azure AD GUID
    # shape (a "sim2real-..."-prefixed string is rejected as a malformed identifier before
    # reaching credential verification), so a bare UUID pair is required to reach the
    # credential-verification stage and prove it is distinct from the structural check above.
    fake_code, fake_message = _error(
        ctx,
        cfg,
        lambda: cfg.put_connector(
            ConnectorConfiguration={
                "azure": {
                    "clientIdentifier": str(uuid.uuid4()),
                    "tenantIdentifier": str(uuid.uuid4()),
                }
            },
            Tags=marker_tag,
        ),
    )
    assert fake_code == "ValidationException", f"expected ValidationException, got {fake_code!r}"
    assert fake_message == "Unable to verify Azure credentials for the provided tenant configuration.", (
        f"expected the Azure-credential-verification message, got {fake_message!r}"
    )

    after = len(cfg.list_connectors().get("ConnectorSummaries", []))
    assert after == before, "neither rejected PutConnector call must create a connector"


def _error(ctx: Any, cfg: Any, fn: Any) -> tuple[str, str]:
    """Return (code, message) on rejection. An unexpected SUCCESS raises -- an over-permissive
    target accepting input real AWS refuses is the strongest signal available. Any resource it did
    create is tagged (via the caller's Tags kwarg) and cleaned up here so the leak is not silent."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"]["Message"]
    arn = result.get("Arn")
    if arn:
        ctx.on_cleanup(lambda: cfg.delete_connector(Arn=arn))
    raise AssertionError(
        f"expected PutConnector to be rejected with ValidationException, but it "
        f"SUCCEEDED and returned {result!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
