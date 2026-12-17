"""fargate-compute-environment-stores-image-type-past-model-length."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "fargate-compute-environment-stores-image-type-past-model-length"
GROUP = "compute-environments"
SERVICES = ["batch"]

# One entry exactly at the modelled maximum of 256 characters and one a character past it.
_AT_MAX = "A" * 256
_PAST_MAX = "B" * 257


def _describe(batch, name):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _until(ctx, read, accept, label, cap_s=300.0):
    """Re-read until ``accept`` holds, within the smaller of ``cap_s`` and the time left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(1.0, min(cap_s, left - 15.0))
    end = time.monotonic() + span
    nap = 1.0
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label} not observed within {span:.0f}s; last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 2, 8.0)


def _remove(ctx, batch, name):
    """Disable, settle, delete, and wait until the compute environment no longer lists."""
    if _describe(batch, name) is None:
        return
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _until(ctx, lambda: _describe(batch, name),
           lambda c: c is None or (c["state"] == "DISABLED" and c["status"] in ("VALID", "INVALID")),
           f"compute environment {name} disabled")
    batch.delete_compute_environment(computeEnvironment=name)
    _until(ctx, lambda: _describe(batch, name), lambda c: c is None, f"compute environment {name} gone")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Fargate compute environment accepts ec2Configuration image types of 256 and 257 characters,
    past the modelled 256 maximum, becomes VALID and reads both back verbatim.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_Ec2Configuration.html
    """
    batch = ctx.client("batch")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-batch-fgimg-")

    made = batch.create_compute_environment(
        computeEnvironmentName=name,
        type="MANAGED",
        state="ENABLED",
        computeResources={
            "type": "FARGATE",
            "maxvCpus": 1,
            "subnets": [net.subnet_ids[0]],
            "securityGroupIds": [net.security_group_id],
            "ec2Configuration": [{"imageType": _AT_MAX}, {"imageType": _PAST_MAX}],
        },
        tags={"sim2real": "fargate-image-type-length"},
    )
    ctx.on_cleanup(lambda: _remove(ctx, batch, name))
    assert made["computeEnvironmentName"] == name, f"created {made['computeEnvironmentName']!r}"

    ce = _until(ctx, lambda: _describe(batch, name),
                lambda c: c is not None and c["status"] == "VALID",
                f"compute environment {name} VALID")
    stored = [entry["imageType"] for entry in ce["computeResources"].get("ec2Configuration", [])]
    lengths = sorted(len(t) for t in stored)
    assert sorted(stored) == [_AT_MAX, _PAST_MAX], (
        f"stored image types have lengths {lengths!r}, expected the 256- and 257-character values"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
