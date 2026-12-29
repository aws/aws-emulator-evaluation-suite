"""fargate-compute-resources-tags-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'fargate-compute-resources-tags-rejected'
GROUP = 'compute-environment-tags'
SERVICES = ['batch']

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"CreateComputeEnvironment was expected to be refused but returned {result!r}")


def _wait(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the deadline passes."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} at the deadline")
        time.sleep(2)


def _environment(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _settled(item) -> bool:
    return item is None or item["status"] in ("VALID", "INVALID")


def _remove_environment(ctx, batch, name: str) -> None:
    """Disable, then delete the environment once settled, and wait until it no longer reads."""
    ce = _wait(ctx, lambda: _environment(batch, name), _settled, "environment settling", 300.0)
    if ce is None:
        return
    if ce["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _wait(ctx, lambda: _environment(batch, name), _settled, "environment disabling", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _wait(ctx, lambda: _environment(batch, name), lambda c: c is None, "environment deletion", 600.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Fargate compute environment refuses computeResources.tags with ClientException and creates
    nothing; the identical request without that member creates the environment under the same name.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_ComputeResource.html
    """
    batch = ctx.client("batch")
    label = ctx.unique_name("sim2real-behav-")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-ce-")
    resources = {"type": "FARGATE", "maxvCpus": 1, "subnets": net.subnet_ids,
                 "securityGroupIds": [net.security_group_id]}

    # Registered first, so an environment the refused call wrongly creates is still removed.
    ctx.on_cleanup(lambda: _remove_environment(ctx, batch, name), holds_earlier=True)
    refused = _refusal(lambda: batch.create_compute_environment(
        computeEnvironmentName=name, type="MANAGED", state="ENABLED",
        computeResources={**resources, "tags": {"sim2real": label}},
        tags={"sim2real": label},
    ))
    code, message, request_id = refused
    assert _UUID.fullmatch(request_id), (
        f"the refusal carries a request id of {len(request_id)} chars, not a UUID"
    )
    # The message ends with the request id the response itself carries.
    expected = ("ClientException",
                f"Error executing request, Exception : tags is not applicable for Fargate., "
                f"RequestId: {request_id}")
    assert (code, message) == expected, (
        f"computeResources.tags on a Fargate environment gave {code!r} {message!r}"
    )
    assert _environment(batch, name) is None, "the refused request left an environment under its name"

    batch.create_compute_environment(
        computeEnvironmentName=name, type="MANAGED", state="ENABLED",
        computeResources=resources, tags={"sim2real": label},
    )
    ce = _wait(ctx, lambda: _environment(batch, name),
               lambda c: c is not None and _settled(c), "environment validation", 300.0)
    assert ce["status"] == "VALID", f"environment status {ce['status']!r}: {ce.get('statusReason')!r}"
    assert not ce["computeResources"].get("tags"), (
        f"the environment created without computeResources.tags reads them as "
        f"{ce['computeResources'].get('tags')!r}"
    )
    assert ce.get("tags") == {"sim2real": label}, f"the environment's own tags read {ce.get('tags')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
