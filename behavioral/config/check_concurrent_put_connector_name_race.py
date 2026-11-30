"""concurrent-put-connector-name-race."""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "concurrent-put-connector-name-race"
GROUP = "concurrency"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and
# client against Azure, and without a registered application the call fails there.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """Two concurrent PutConnector calls with one well-formed but unverifiable Azure tenant/client
    pair are both rejected with ValidationException: credential verification runs before any
    duplicate-configuration race logic, so neither racer slips past it and no connector is left.
    """
    config = ctx.client("config")

    before = config.list_connectors().get("ConnectorSummaries", [])

    # Positive control: an empty configuration fails an earlier, distinct validation stage, so
    # the race below fails on credential verification, not a blanket PutConnector denial.
    structural_code, structural_message = _error(lambda: config.put_connector(ConnectorConfiguration={}))
    assert structural_code == "ValidationException", f"expected ValidationException, got {structural_code!r}"
    assert structural_message == "ConnectorConfiguration must contain at least one provider", (
        structural_message
    )

    connector_config = {
        "azure": {
            "tenantIdentifier": str(uuid.uuid4()),
            "clientIdentifier": str(uuid.uuid4()),
        }
    }

    def _fire():
        try:
            return ("ok", config.put_connector(ConnectorConfiguration=connector_config)["Arn"], "")
        except ClientError as exc:
            return ("error", exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_fire) for _ in range(2)]
        results = [f.result() for f in futures]

    successes = [r for r in results if r[0] == "ok"]
    for _, arn, _ in successes:
        ctx.on_cleanup(lambda arn=arn: config.delete_connector(Arn=arn))

    assert not successes, f"expected both concurrent racers to be rejected, {len(successes)} succeeded: {successes}"
    codes = {r[1] for r in results}
    assert codes == {"ValidationException"}, f"expected both racers rejected with ValidationException, got {codes}"
    messages = {r[2] for r in results}
    assert messages == {"Unable to verify Azure credentials for the provided tenant configuration."}, (
        f"expected both racers to fail identically on Azure credential verification, got {messages}"
    )
    assert structural_message not in messages, (
        "expected the credential-verification rejection to carry a different message than the "
        f"structural (missing-provider) rejection above, both were {structural_message!r}"
    )

    # Independent read at the destination: the race left no connector behind, half-created or otherwise.
    after = config.list_connectors().get("ConnectorSummaries", [])
    assert len(after) == len(before), f"expected no new connector, before={len(before)} after={len(after)}"


def _error(fn):
    """Call fn(); return its botocore (Error.Code, Error.Message). An unexpected SUCCESS raises,
    so an accepted invalid call never reads as a code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

