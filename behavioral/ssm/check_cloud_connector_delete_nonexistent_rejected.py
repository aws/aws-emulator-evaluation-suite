"""cloud-connector-delete-nonexistent-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-connector-delete-nonexistent-rejected"
GROUP = "overly-permissive"
SERVICES = ["ssm"]

_NOT_FOUND = "CloudConnector not found for account."


# sweep:never — SSM cloud connector and just-in-time access calls run only attended.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """DeleteCloudConnector on two unknown ids fails with ResourceNotFoundException "CloudConnector
    not found for account.", GetCloudConnector on the same id fails the same way, and
    ListCloudConnectors answers."""
    ssm = ctx.client("ssm")

    before = ssm.list_cloud_connectors()
    assert "CloudConnectors" in before, f"ListCloudConnectors malformed: {before}"

    for attempt in range(2):
        unknown_id = str(uuid.uuid4())
        code, message = _error_code(
            lambda: ssm.delete_cloud_connector(CloudConnectorId=unknown_id)
        )
        assert code == "ResourceNotFoundException", (
            f"attempt {attempt}: DeleteCloudConnector({unknown_id}) expected "
            f"ResourceNotFoundException, got {code!r}"
        )
        assert message == _NOT_FOUND, (
            f"attempt {attempt}: expected message {_NOT_FOUND!r}, got {message!r}"
        )

        get_code, get_message = _error_code(
            lambda: ssm.get_cloud_connector(CloudConnectorId=unknown_id)
        )
        assert get_code == "ResourceNotFoundException", (
            f"attempt {attempt}: independent read GetCloudConnector({unknown_id}) "
            f"expected ResourceNotFoundException, got {get_code!r}"
        )
        assert get_message == _NOT_FOUND, (
            f"attempt {attempt}: expected message {_NOT_FOUND!r}, got {get_message!r}"
        )


def _error_code(fn):
    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")
    raise AssertionError(f"expected rejection, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)


