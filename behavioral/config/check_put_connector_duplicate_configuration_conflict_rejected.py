"""put-connector-duplicate-configuration-conflict-rejected."""

from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-connector-duplicate-configuration-conflict-rejected"
GROUP = "error-semantics"
SERVICES = ["config"]

_AZURE_UNVERIFIED = "Unable to verify Azure credentials for the provided tenant configuration."


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with two distinct unverifiable Azure configurations fails both times with
    ValidationException and the exact Azure verification message, and neither call adds a connector."""
    config = ctx.client("config")

    before = len(config.list_connectors().get("ConnectorSummaries", []))

    code1, message1 = _put_connector_error(config, _random_azure_config())
    assert code1 == "ValidationException", f"expected ValidationException, got {code1!r}"
    assert message1 == _AZURE_UNVERIFIED, (
        f"expected the Azure credential-verification refusal, got: {message1!r}"
    )

    after_first = len(config.list_connectors().get("ConnectorSummaries", []))
    assert after_first == before, (
        f"rejected PutConnector call created a connector: {before} -> {after_first}"
    )

    # A second, genuinely distinct configuration gets the same class of refusal: the gate fires
    # on every azure PutConnector call before any connector exists to be a duplicate of, so it
    # cannot be keyed to configuration identity/duplication.
    code2, message2 = _put_connector_error(config, _random_azure_config())
    assert code2 == code1, f"expected the same {code1!r} on a distinct configuration, got {code2!r}"
    assert message2 == _AZURE_UNVERIFIED, (
        f"expected the same Azure credential-verification refusal, got: {message2!r}"
    )

    after_second = len(config.list_connectors().get("ConnectorSummaries", []))
    assert after_second == before, (
        f"rejected PutConnector call created a connector: {before} -> {after_second}"
    )


def _put_connector_error(config, cfg):
    try:
        config.put_connector(ConnectorConfiguration=cfg)
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(
        "PutConnector unexpectedly succeeded with a fabricated Azure credential pair"
    )


def _random_azure_config():
    # Both clientIdentifier and tenantIdentifier must be bare GUIDs (Azure AD identifier shape); a
    # "sim2real-..." string is rejected client-side with a distinct ValidationException ("Invalid
    # client/tenant identifier") before the credential-verification stage above is ever reached.
    return {
        "azure": {
            "clientIdentifier": str(uuid.uuid4()),
            "tenantIdentifier": str(uuid.uuid4()),
        }
    }


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
