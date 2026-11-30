"""e2e-connector-write-read-delete-flow."""
from __future__ import annotations

import uuid

from behavioral_harness import tags

CHECK = "e2e-connector-write-read-delete-flow"
GROUP = "e2e"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with a well-formed but unverifiable Azure tenant and client fails with
    ValidationException "Unable to verify Azure credentials for the provided tenant configuration.", and
    ListConnectors returns the same connectors before and after."""
    config = ctx.client("config")

    before = _list_all_connector_arns(config)

    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    code, message = _error_code_and_message(
        lambda: config.put_connector(
            ConnectorConfiguration={"azure": {"tenantIdentifier": tenant_id, "clientIdentifier": client_id}}
        )
    )
    assert code == "ValidationException", f"expected ValidationException, got {code} ({message!r})"
    assert message == "Unable to verify Azure credentials for the provided tenant configuration.", (
        f"expected the Azure-credential-verification refusal, got message: {message!r}"
    )

    after = _list_all_connector_arns(config)
    assert after == before, "a rejected PutConnector(azure) must not leave a connector behind"


def _error_code_and_message(fn):
    from botocore.exceptions import ClientError
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"expected PutConnector to be rejected, got a response: {result!r}")


def _list_all_connector_arns(config):
    arns = set()
    next_token = None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        page = config.list_connectors(**kwargs)
        arns.update(s["arn"] for s in page.get("ConnectorSummaries", []))
        next_token = page.get("NextToken")
        if not next_token:
            break
    return arns


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
