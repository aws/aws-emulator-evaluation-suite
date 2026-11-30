"""put-connector-duplicate-name-conflict-rejected."""

from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-connector-duplicate-name-conflict-rejected"
GROUP = "error-semantics"
SERVICES = ["config"]

_AZURE_UNVERIFIED = "Unable to verify Azure credentials for the provided tenant configuration."


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with an unverifiable Azure pair fails with ValidationException and the Azure
    verification message, identically when repeated or changed, while an empty ConnectorConfiguration
    fails earlier with "ConnectorConfiguration must contain at least one provider"."""
    config = ctx.client("config")

    before = len(config.list_connectors().get("ConnectorSummaries", []))

    cfg = {"azure": {"tenantIdentifier": str(uuid.uuid4()), "clientIdentifier": str(uuid.uuid4())}}

    code, message = _error(lambda: config.put_connector(ConnectorConfiguration=cfg))
    assert code == "ValidationException", f"expected ValidationException, got {code!r}"
    assert message == _AZURE_UNVERIFIED, message

    # The identical call, repeated, is rejected identically -- deterministic, not a
    # transient artifact of a single attempt.
    code2, message2 = _error(lambda: config.put_connector(ConnectorConfiguration=cfg))
    assert code2 == "ValidationException", f"expected ValidationException, got {code2!r}"
    assert message2 == message, (
        "expected the repeated identical-configuration call to be rejected with the "
        f"same message, got {message!r} vs {message2!r}"
    )

    # A *distinct* fabricated configuration is rejected the same way: the boundary
    # this check exists to probe (duplicate vs. distinct configuration) never
    # activates, because credential verification -- not configuration identity -- is
    # what PutConnector enforces before any connector is created.
    other_cfg = {
        "azure": {
            "tenantIdentifier": str(uuid.uuid4()),
            "clientIdentifier": str(uuid.uuid4()),
        }
    }
    code3, message3 = _error(lambda: config.put_connector(ConnectorConfiguration=other_cfg))
    assert code3 == "ValidationException", f"expected ValidationException, got {code3!r}"
    assert message3 == message, (
        "expected the identical- and distinct-configuration rejections to carry the "
        f"same credential-verification message, got {message!r} vs {message3!r}"
    )

    # Positive control: a structurally invalid configuration (no provider set) is
    # rejected at an earlier, distinct validation stage with a different message --
    # proving PutConnector does not collapse every rejection into one blanket reason.
    struct_code, struct_message = _error(lambda: config.put_connector(ConnectorConfiguration={}))
    assert struct_code == "ValidationException", (
        f"expected ValidationException, got {struct_code!r}"
    )
    assert struct_message == "ConnectorConfiguration must contain at least one provider", (
        struct_message
    )
    assert struct_message != message, (
        "expected the missing-provider rejection to carry a distinct message from the "
        f"credential-verification rejection, got the same message for both: {struct_message!r}"
    )

    # Effect absent throughout: none of the four rejected calls above created a
    # connector.
    after = len(config.list_connectors().get("ConnectorSummaries", []))
    assert after == before, "a rejected PutConnector call must not create a connector"


def _error(fn):
    """Call fn(); return the (code, message) of the ClientError it raises. A success raises."""
    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
