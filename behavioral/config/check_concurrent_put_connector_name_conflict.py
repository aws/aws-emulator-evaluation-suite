"""concurrent-put-connector-name-conflict."""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "concurrent-put-connector-name-conflict"
GROUP = "concurrency"
SERVICES = ["config"]

_AZURE_UNVERIFIED_MESSAGE = "Unable to verify Azure credentials for the provided tenant configuration."


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """Two concurrent PutConnector calls with the same unverifiable Azure tenant and client both fail with
    ValidationException and the exact "Unable to verify Azure credentials" message, and the connector
    count is unchanged."""
    cfg = ctx.client("config")
    tenant = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    connector_config = {"azure": {"tenantIdentifier": tenant, "clientIdentifier": client_id}}
    marker_tag = [{"Key": "Name", "Value": ctx.unique_name("sim2real-behav-connector-")}]

    created_arns: list[str] = []
    errors: list[str] = []
    messages: list[str] = []

    before_count = len(cfg.list_connectors(MaxResults=100).get("ConnectorSummaries", []))

    def _put() -> None:
        try:
            resp = cfg.put_connector(ConnectorConfiguration=connector_config, Tags=marker_tag)
            created_arns.append(resp["Arn"])
        except ClientError as exc:
            errors.append(exc.response["Error"]["Code"])
            messages.append(exc.response["Error"].get("Message", ""))

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_put) for _ in range(2)]
        for f in futures:
            f.result()

    for arn in created_arns:
        ctx.on_cleanup(lambda arn=arn: cfg.delete_connector(Arn=arn))

    # Neither concurrent call may succeed with unverifiable Azure credentials --
    # credential verification happens before any connector object is committed,
    # so the race can never leave a half-created connector behind.
    assert not created_arns, (
        f"expected both concurrent PutConnector calls with unverifiable Azure "
        f"credentials to fail, but {len(created_arns)} succeeded: {created_arns}"
    )
    assert len(errors) == 2, f"expected two rejections, got {len(errors)}: {errors}"
    assert set(errors) == {"ValidationException"}, (
        f"expected both concurrent calls to fail identically with ValidationException, got {errors}"
    )
    assert messages == [_AZURE_UNVERIFIED_MESSAGE] * 2, (
        f"expected both ValidationException messages to name the Azure credential "
        f"verification that rejected the request, got {messages}"
    )

    # Effect absent via an independent read: list_connectors (a different
    # operation than the one that mutated) shows no new connector, confirming
    # the local created_arns tracking above is not the only evidence.
    after_count = len(cfg.list_connectors(MaxResults=100).get("ConnectorSummaries", []))
    assert after_count == before_count, (
        f"expected list_connectors to show no new connector after two rejected "
        f"PutConnector calls, went from {before_count} to {after_count}"
    )

    # A subsequent, sequential PutConnector with the same unverifiable
    # configuration is *also* rejected -- the rejection is deterministic, not a
    # race artifact of the two simultaneous calls above.
    try:
        cfg.put_connector(ConnectorConfiguration=connector_config)
        raise AssertionError("expected PutConnector with unverifiable Azure credentials to be rejected")
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "ValidationException"
        assert exc.response["Error"].get("Message") == _AZURE_UNVERIFIED_MESSAGE, exc.response["Error"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

