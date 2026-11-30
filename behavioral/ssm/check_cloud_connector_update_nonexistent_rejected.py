"""cloud-connector-update-nonexistent-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-connector-update-nonexistent-rejected"
GROUP = "overly-permissive"
SERVICES = ["ssm"]

_NOT_FOUND = "CloudConnector not found for account."


# sweep:never — SSM cloud connector and just-in-time access calls run only attended.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """UpdateCloudConnector and GetCloudConnector on an unknown id fail with ResourceNotFoundException
    "CloudConnector not found for account.", and ListCloudConnectors returns the same ids before and
    after."""
    ssm = ctx.client("ssm")
    unknown_id = str(uuid.uuid4())

    # positive control: the CloudConnector API surface is healthy and the fake
    # id is not already present, so the rejection below is attributable to the
    # never-created id rather than to the whole operation being unreachable.
    before = ssm.list_cloud_connectors()
    assert "CloudConnectors" in before, f"ListCloudConnectors missing CloudConnectors key: {before}"
    before_ids = {c["CloudConnectorId"] for c in before["CloudConnectors"]}
    assert unknown_id not in before_ids, f"fake id {unknown_id} unexpectedly already present"

    code, message = _error(
        lambda: ssm.update_cloud_connector(
            CloudConnectorId=unknown_id, DisplayName=ctx.unique_name("sim2real-ssmcc-nope-")
        )
    )
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code!r}"
    assert message == _NOT_FOUND, f"UpdateCloudConnector message: {message!r}"

    get_code, get_message = _error(lambda: ssm.get_cloud_connector(CloudConnectorId=unknown_id))
    assert get_code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {get_code!r}"
    assert get_message == _NOT_FOUND, f"GetCloudConnector message: {get_message!r}"

    after = ssm.list_cloud_connectors()
    after_ids = {c["CloudConnectorId"] for c in after["CloudConnectors"]}
    assert after_ids == before_ids, f"list changed after a rejected update: {before_ids} -> {after_ids}"


def _error(fn):
    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, call unexpectedly succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)


