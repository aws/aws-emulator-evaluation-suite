"""put-connector-max-number-exceeded-blocked."""

from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-connector-max-number-exceeded-blocked"
GROUP = "overly-permissive"
SERVICES = ["config"]

_AZURE_UNVERIFIED = "Unable to verify Azure credentials for the provided tenant configuration."


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and
# client against Azure, and without a registered application the call fails there.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector(azure) rejects a non-GUID identifier pair for its shape and a GUID-shaped but
    unregistered pair with a distinct Azure-verification message, creating no connector.
    """
    # Without a registered Azure application the quota boundary is unreachable: every call fails
    # verification first.
    config = ctx.client("config")
    marker_tag = [{"Key": "Name", "Value": ctx.unique_name("sim2real-behav-connector-")}]

    before = len(config.list_connectors().get("ConnectorSummaries", []))

    # Positive control: PutConnector(azure) is reachable, and validates identifier shape, so the
    # credential-verification rejection below is not "everything about PutConnector is denied".
    malformed_cfg = {"azure": {"tenantIdentifier": "not-a-guid", "clientIdentifier": "not-a-guid"}}
    try:
        config.put_connector(ConnectorConfiguration=malformed_cfg, Tags=marker_tag)
    except ClientError as e:
        shape_code = e.response["Error"]["Code"]
        shape_message = e.response["Error"].get("Message", "")
        assert shape_code == "ValidationException", (
            f"expected ValidationException for a non-GUID identifier pair, got {shape_code}: {shape_message}"
        )
        assert shape_message == "Invalid tenant identifier", shape_message
    else:
        raise AssertionError(
            "PutConnector(azure) accepted a non-GUID tenantIdentifier/clientIdentifier pair"
        )

    # GUID-shaped but unregistered: passes shape validation, reaches the live Azure AD handshake,
    # which cannot succeed without a genuine, reachable Azure AD app registration.
    cfg = {
        "azure": {
            "tenantIdentifier": str(uuid.uuid4()),
            "clientIdentifier": str(uuid.uuid4()),
        }
    }
    try:
        resp = config.put_connector(ConnectorConfiguration=cfg, Tags=marker_tag)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        message = e.response["Error"].get("Message", "")
        assert code == "ValidationException", f"expected ValidationException, got {code}: {message}"
        assert message != shape_message, (
            "the credential-verification rejection returned the identical message as the "
            "shape-validation rejection, so the target may not be performing a live Azure AD "
            "handshake at all"
        )
        assert message == _AZURE_UNVERIFIED, message
    else:
        ctx.on_cleanup(lambda: _best_effort_delete_connector(config, resp["Arn"]))
        raise AssertionError(
            f"PutConnector(azure) accepted a fabricated tenantIdentifier/clientIdentifier pair "
            f"and created {resp['Arn']}; real AWS performs a live Azure AD handshake and rejects "
            "any pair that does not correspond to a genuine, reachable Azure AD app registration"
        )

    # Effect absent: neither rejected attempt left a connector behind.
    after = len(config.list_connectors().get("ConnectorSummaries", []))
    assert after == before, (
        "a connector was left behind by a call that should have been rejected before creation"
    )


def _best_effort_delete_connector(config, arn):
    try:
        config.delete_connector(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
