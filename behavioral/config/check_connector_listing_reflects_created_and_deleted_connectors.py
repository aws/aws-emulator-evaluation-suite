"""connector-listing-reflects-created-and-deleted-connectors."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connector-listing-reflects-created-and-deleted-connectors"
GROUP = "data-plane"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector with an unverifiable Azure tenant fails with ValidationException and the exact Azure
    verification message, DeleteConnector on a made-up ARN fails with "The connector ARN provided is not
    valid.", and ListConnectors is unchanged after each."""
    config = ctx.client("config")
    sts = ctx.client("sts")
    account_id = sts.get_caller_identity()["Account"]

    def _list_all_connector_arns():
        arns = []
        next_token = None
        while True:
            kwargs = {"NextToken": next_token} if next_token else {}
            resp = config.list_connectors(**kwargs)
            arns.extend(s["arn"] for s in resp.get("ConnectorSummaries", []))
            next_token = resp.get("NextToken")
            if not next_token:
                break
        return arns

    baseline_arns = _list_all_connector_arns()

    fake_tenant = str(uuid.uuid4())
    fake_client = str(uuid.uuid4())
    try:
        config.put_connector(
            ConnectorConfiguration={
                "azure": {"tenantIdentifier": fake_tenant, "clientIdentifier": fake_client}
            }
        )
        raise AssertionError(
            "PutConnector succeeded with a fabricated, unverifiable Azure tenant/"
            "client -- real AWS is expected to reject this with ValidationException"
        )
    except ClientError as e:
        assert e.response["Error"]["Code"] == "ValidationException", e.response["Error"]
        assert e.response["Error"]["Message"] == "Unable to verify Azure credentials for the provided tenant configuration.", e.response["Error"]

    # The rejected attempt must leave the connector inventory completely unchanged --
    # ListConnectors must reflect exactly the state that existed before the failed
    # PutConnector call, not a stale-vs-fresh discrepancy or a phantom entry.
    after_rejected_attempt = _list_all_connector_arns()
    assert after_rejected_attempt == baseline_arns, (baseline_arns, after_rejected_attempt)

    fake_arn = f"arn:aws:config:{ctx.region}:{account_id}:connector/does-not-exist-{uuid.uuid4()}"
    try:
        config.delete_connector(Arn=fake_arn)
        raise AssertionError("DeleteConnector on a non-existent ARN unexpectedly succeeded")
    except ClientError as e:
        # For both a "does-not-exist-<uuid>" id and a bare uuid, AWS Config's
        # connector-ARN validation rejects a fabricated id
        # as malformed before it ever reaches not-found handling, so ValidationException
        # is the one deterministic answer -- not "either", which would accept anything
        # DeleteConnector is modelled to raise for this operation.
        assert e.response["Error"]["Code"] == "ValidationException", e.response["Error"]
        assert e.response["Error"]["Message"] == "The connector ARN provided is not valid.", e.response["Error"]

    # Terminal, independent read: neither the rejected PutConnector nor the rejected
    # DeleteConnector left any side effect on the live inventory.
    final_arns = _list_all_connector_arns()
    assert final_arns == baseline_arns, (baseline_arns, final_arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
