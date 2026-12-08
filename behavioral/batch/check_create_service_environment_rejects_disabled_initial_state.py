"""create-service-environment-rejects-disabled-initial-state."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-service-environment-rejects-disabled-initial-state'
GROUP = 'validation'
SERVICES = ['batch']

_LIMITS = [{"maxCapacity": 1, "capacityUnit": "NUM_INSTANCES"}]
# A refusal message ends with the answer's own request id, which differs on every call.
_REQUEST_ID = re.compile(r", RequestId: [0-9a-f-]+$")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the create to be refused, but it succeeded: {result!r}")


def _environments(batch, name: str) -> list[dict]:
    return batch.describe_service_environments(serviceEnvironments=[name])["serviceEnvironments"]


def _wait_settled(ctx, batch, name: str, budget_s: float) -> dict | None:
    """The environment once its status is VALID or INVALID, or None when it no longer lists."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 5) if left else budget_s)
    while True:
        envs = _environments(batch, name)
        if not envs or envs[0]["status"] in ("VALID", "INVALID"):
            return envs[0] if envs else None
        if time.monotonic() > deadline:
            raise AssertionError(f"service environment still {envs[0]['status']!r} after {budget_s}s")
        time.sleep(2)


def _remove(ctx, batch, name: str) -> None:
    """Disable, delete and wait until the environment no longer lists; absent is already done."""
    env = _wait_settled(ctx, batch, name, 300)
    if env is None:
        return
    if env["state"] != "DISABLED":
        batch.update_service_environment(serviceEnvironment=name, state="DISABLED")
        if _wait_settled(ctx, batch, name, 300) is None:
            return
    batch.delete_service_environment(serviceEnvironment=name)
    left = ctx.time_left()
    deadline = time.monotonic() + (min(300, left - 5) if left else 300)
    while True:
        if not _environments(batch, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service environment {name} still lists 300s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A new service environment cannot start DISABLED, though DISABLED is a valid state: the
    create is refused and stores nothing, and the same create with state ENABLED succeeds.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_CreateServiceEnvironment.html
    """
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-batch-se-")
    ctx.on_cleanup(lambda n=name: _remove(ctx, batch, n))

    def create(state: str):
        return batch.create_service_environment(
            serviceEnvironmentName=name, serviceEnvironmentType="SAGEMAKER_TRAINING",
            state=state, capacityLimits=_LIMITS, tags={"sim2real": CHECK},
        )

    code, message = _refusal(lambda: create("DISABLED"))
    message = _REQUEST_ID.sub(", RequestId: <id>", message)
    expected = (
        "Error executing request, Exception : Service environment must be created in ENABLED "
        "state., RequestId: <id>"
    )
    assert (code, message) == ("ClientException", expected), (
        f"state DISABLED was refused with {(code, message)!r}, expected {('ClientException', expected)!r}"
    )
    stored = _environments(batch, name)
    assert stored == [], f"the refused create still stored {len(stored)} environment(s) under its name"

    created = create("ENABLED")
    arn = created["serviceEnvironmentArn"]
    assert arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:service-environment/{name}", (
        f"the ENABLED create returned an ARN of {len(arn)} chars that is not this account's "
        "service-environment/<name> in this region"
    )
    env = _wait_settled(ctx, batch, name, 300)
    assert env is not None, "the ENABLED environment does not list after its create"
    got = (env["status"], env["state"], env["serviceEnvironmentType"], env["capacityLimits"])
    assert got == ("VALID", "ENABLED", "SAGEMAKER_TRAINING", _LIMITS), (
        f"the ENABLED environment reads (status, state, type, limits) {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
