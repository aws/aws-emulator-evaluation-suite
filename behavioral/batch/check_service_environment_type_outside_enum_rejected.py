"""service-environment-type-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'service-environment-type-outside-enum-rejected'
GROUP = 'validation'
SERVICES = ['batch']

_CAPACITY = [{"maxCapacity": 1, "capacityUnit": "NUM_INSTANCES"}]


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` raises; a success raises naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _described(batch, name: str) -> list[dict]:
    return batch.describe_service_environments(serviceEnvironments=[name])["serviceEnvironments"]


def _until_valid(batch, name: str, budget_s: float) -> dict:
    """Poll the service environment until it reads VALID; INVALID fails at once."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        found = _described(batch, name)
        assert len(found) == 1, f"DescribeServiceEnvironments for {name!r} returned {found!r}"
        status = found[0]["status"]
        if status == "VALID":
            return found[0]
        assert status != "INVALID", f"service environment went INVALID: {found[0]!r}"
        assert time.monotonic() + delay < deadline, f"service environment still {status!r} at the deadline"
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _remove(batch, name: str):
    """Disable, delete and poll until the service environment no longer describes."""

    def undo() -> None:
        found = _described(batch, name)
        if not found:
            return
        if found[0]["state"] == "ENABLED":
            _until_valid(batch, name, 180)
            batch.update_service_environment(serviceEnvironment=name, state="DISABLED")
        _until_valid(batch, name, 180)
        batch.delete_service_environment(serviceEnvironment=name)
        deadline = time.monotonic() + 300
        delay = 2.0
        while (found := _described(batch, name)) and found[0]["status"] != "DELETED":
            if time.monotonic() > deadline:
                raise AssertionError(f"service environment {name!r} still {found[0]['status']!r} after delete")
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A service environment type other than SAGEMAKER_TRAINING, its lowercase spelling included,
    is refused and creates nothing; SAGEMAKER_TRAINING creates one that reads back VALID.
    """
    batch = ctx.client("batch")
    refused = ctx.unique_name("sim2real-behav-setype-no-")
    name = ctx.unique_name("sim2real-behav-setype-")

    def create(env_name: str, env_type: str) -> dict:
        out = batch.create_service_environment(
            serviceEnvironmentName=env_name, serviceEnvironmentType=env_type, state="ENABLED",
            capacityLimits=_CAPACITY, tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_remove(batch, env_name))
        return out

    for env_type in ("SAGEMAKER_INFERENCE", "sagemaker_training"):
        code, message, request_id = _refusal(lambda t=env_type: create(refused, t))
        assert code == "ClientException", f"type {env_type!r} answered {code!r}, expected ClientException"
        expected = (
            f"Error executing request, Exception : Invalid service environment type {env_type}. "
            f'Valid service environment types are ["SAGEMAKER_TRAINING"]., RequestId: {request_id}'
        )
        assert message == expected, f"type {env_type!r} answered message {message!r}, expected {expected!r}"
    assert _described(batch, refused) == [], "a refused request left a service environment behind"

    out = create(name, "SAGEMAKER_TRAINING")
    arn = f"arn:aws:batch:{ctx.region}:{ctx.account}:service-environment/{name}"
    assert out["serviceEnvironmentArn"] == arn, f"CreateServiceEnvironment returned {out['serviceEnvironmentArn']!r}"
    env = _until_valid(batch, name, ctx.time_left() - 10)
    assert env["serviceEnvironmentType"] == "SAGEMAKER_TRAINING", (
        f"the environment reads back type {env['serviceEnvironmentType']!r}"
    )
    assert env["capacityLimits"] == _CAPACITY, f"capacity limits read back {env['capacityLimits']!r}"
    assert env["tags"] == {"sim2real": CHECK}, f"tags read back {env['tags']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
