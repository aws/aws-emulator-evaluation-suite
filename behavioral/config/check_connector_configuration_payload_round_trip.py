"""connector-configuration-payload-round-trip."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connector-configuration-payload-round-trip"
GROUP = "representation"
SERVICES = ["config"]


# sweep:never — needs an Azure application the run owns: PutConnector verifies the Azure tenant and client against Azure, and without a registered application the call fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """PutConnector fails with ValidationException "Invalid tenant identifier" and "Invalid client
    identifier" for non-GUID Azure identifiers, and GetConnector with "The connector ARN provided is not
    valid." for a made-up ARN."""
    cfg = ctx.client("config")

    # A malformed (non-GUID) Azure tenantIdentifier is rejected by validation
    # before any attempt to contact Azure is made.
    bad_configuration = {
        "azure": {
            "tenantIdentifier": "not-a-guid " + uuid.uuid4().hex,
            "clientIdentifier": str(uuid.uuid4()),
        }
    }
    code, message = _error_code(lambda: cfg.put_connector(ConnectorConfiguration=bad_configuration))
    assert code == "ValidationException", f"expected ValidationException, got {code!r}"
    assert message == "Invalid tenant identifier", (
        f"expected the tenant-format-specific message, got {message!r}"
    )

    # A malformed (non-GUID) Azure clientIdentifier is rejected the same way.
    bad_configuration2 = {
        "azure": {
            "tenantIdentifier": str(uuid.uuid4()),
            "clientIdentifier": "not-a-guid",
        }
    }
    code2, message2 = _error_code(lambda: cfg.put_connector(ConnectorConfiguration=bad_configuration2))
    assert code2 == "ValidationException", f"expected ValidationException, got {code2!r}"
    assert message2 == "Invalid client identifier", (
        f"expected the client-format-specific message, got {message2!r}"
    )

    # GetConnector on a syntactically-valid but nonexistent Arn is rejected,
    # not silently returned as an empty/default connector.
    fake_arn = f"arn:aws:config:{ctx.region}:{ctx.account}:connector/sim2real-nonexistent-{uuid.uuid4().hex}"
    code3, message3 = _error_code(lambda: cfg.get_connector(Arn=fake_arn))
    assert code3 == "ValidationException", (
        f"expected a rejection for a nonexistent connector Arn, got {code3!r}"
    )
    assert message3 == "The connector ARN provided is not valid.", (
        f"expected the invalid-connector-ARN message, got {message3!r}"
    )


def _error_code(fn):
    """Return (code, message) of the rejection; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)


