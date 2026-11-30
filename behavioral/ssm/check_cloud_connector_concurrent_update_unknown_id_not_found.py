"""cloud-connector-concurrent-update-unknown-id-not-found."""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

from behavioral_harness import tags

CHECK = "cloud-connector-concurrent-update-unknown-id-not-found"
GROUP = "concurrency"
SERVICES = ["ssm"]


# sweep:never — SSM cloud connector and just-in-time access calls run only attended.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """Five concurrent UpdateCloudConnector calls on a never-created id all fail with
    ResourceNotFoundException and the same message, and a later single call fails the same way:
    concurrent access creates no connector."""
    ssm = ctx.client("ssm")
    fake_id = str(uuid.uuid4())

    def _update() -> tuple[str, str]:
        return _error_code(
            lambda: ssm.update_cloud_connector(CloudConnectorId=fake_id, DisplayName="racer")
        )

    with ThreadPoolExecutor(max_workers=5) as pool:
        codes = list(pool.map(lambda _idx: _update(), range(5)))

    expected = ("ResourceNotFoundException", "CloudConnector not found for account.")
    assert codes == [expected] * 5, (
        f"expected all 5 concurrent racers to get {expected}, got {codes}"
    )

    # A subsequent, non-concurrent call must behave identically: nothing about the concurrent
    # burst left behind a phantom connector record.
    follow_up = _update()
    assert follow_up == expected, (
        f"expected a post-burst UpdateCloudConnector on the same unknown id to still get "
        f"{expected}, got {follow_up!r}"
    )


def _error_code(fn) -> tuple[str, str]:
    """Call fn(); return its botocore error (code, message). An unexpected SUCCESS raises, because
    an emulator ACCEPTING an update against an id that was never created is the strongest signal
    available."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected ResourceNotFoundException for an unknown CloudConnectorId, but the call "
        f"SUCCEEDED and returned {result!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
