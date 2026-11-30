"""list-connectors-pagination-completeness."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-connectors-pagination-completeness"
GROUP = "data-plane"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """ListConnectors paged with a small MaxResults returns no duplicate ARNs, PutConnector with an
    unverifiable Azure tenant fails with ValidationException and the exact Azure verification message,
    and the paged listing is unchanged after."""
    cfg = ctx.client("config")

    def _paginate():
        arns = []
        next_token = None
        for _ in range(100):
            kwargs = {"MaxResults": 2}
            if next_token:
                kwargs["NextToken"] = next_token
            page = cfg.list_connectors(**kwargs)
            arns.extend(s["arn"] for s in page.get("ConnectorSummaries", []))
            next_token = page.get("NextToken")
            if not next_token:
                break
        else:
            raise AssertionError("ListConnectors pagination did not terminate within 100 pages")
        return arns

    # Positive control: the account and credentials are healthy for this API --
    # a plain paginated read succeeds before PutConnector is ever touched.
    baseline_arns = _paginate()
    assert len(baseline_arns) == len(set(baseline_arns)), (
        f"duplicate connector ARN within a single paginated read: {baseline_arns}"
    )

    try:
        cfg.put_connector(
            ConnectorConfiguration={
                "azure": {
                    "tenantIdentifier": str(uuid.uuid4()),
                    "clientIdentifier": str(uuid.uuid4()),
                }
            }
        )
        raise AssertionError(
            "PutConnector succeeded with a fabricated, unverifiable Azure tenant/client "
            "pair -- real AWS is expected to reject this with ValidationException before "
            "creating anything"
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        message = e.response["Error"].get("Message", "")
        assert code == "ValidationException", (code, message)
        assert message == "Unable to verify Azure credentials for the provided tenant configuration.", (
            f"expected the exact Azure-handshake refusal, got Message={message!r}"
        )

    # The rejected attempt must leave the paginated view exactly as it was -- no
    # phantom connector, no gap, no duplicate introduced by the failed create.
    after_arns = _paginate()
    assert sorted(after_arns) == sorted(baseline_arns), (
        f"ListConnectors view changed after a rejected PutConnector: "
        f"expected {sorted(baseline_arns)}, got {sorted(after_arns)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
