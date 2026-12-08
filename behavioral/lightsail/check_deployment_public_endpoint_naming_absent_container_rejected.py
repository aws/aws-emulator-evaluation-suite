"""deployment-public-endpoint-naming-absent-container-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-public-endpoint-naming-absent-container-rejected"
GROUP = "containers"
SERVICES = ["lightsail"]

# AWS-published Amazon Linux 2023 image index, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_SERVICE_WAIT_S = 900.0
_CONTAINERS = {
    "idler": {"image": _IMAGE, "command": ["/bin/sh", "-c", "exec sleep 3600"]},
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _state(ls, name):
    found = ls.get_container_services(serviceName=name)["containerServices"]
    assert len(found) == 1, f"GetContainerServices for {name!r} returned {len(found)} services"
    return found[0]["state"]


def _poll(ctx, read, done, what):
    """Re-read until ``done(value)`` holds; raise naming the last value when time runs out."""
    deadline = time.monotonic() + min(_SERVICE_WAIT_S, max(ctx.time_left() - 120.0, 30.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _remove_service(ls, name):
    """Delete the service, waiting out a transition state, then poll until it reads not found."""
    for attempt in range(10):
        try:
            ls.delete_container_service(serviceName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    for attempt in range(30):
        try:
            ls.get_container_services(serviceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"container service {name!r} still reads after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateContainerServiceDeployment refuses a public endpoint naming a container the deployment
    lacks and records no deployment; the same containers without that endpoint deploy and run.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-ls-ep-")

    ls.create_container_service(
        serviceName=name, power="nano", scale=1, tags=[{"key": "purpose", "value": "test"}]
    )
    ctx.on_cleanup(lambda n=name: _remove_service(ls, n))
    _poll(ctx, lambda: _state(ls, name), lambda s: s == "READY",
          f"container service {name!r} reaching READY")

    got = _refusal(lambda: ls.create_container_service_deployment(
        serviceName=name,
        containers=_CONTAINERS,
        publicEndpoint={"containerName": "absent", "containerPort": 80},
    ))
    want = ("InvalidInputException",
            "Invalid container name. You must specify the name of a container that is in the "
            "containers portion of the request.")
    assert got == want, f"a public endpoint naming a missing container was refused with {got!r}"

    after = ls.get_container_service_deployments(serviceName=name)["deployments"]
    assert after == [], f"the refused deployment left deployments {after!r}"
    assert _state(ls, name) == "READY", "the refused deployment moved the service out of READY"

    accepted = ls.create_container_service_deployment(serviceName=name, containers=_CONTAINERS)
    nxt = accepted["containerService"].get("nextDeployment") or {}
    assert nxt.get("version") == 1, f"the control deployment's nextDeployment was {nxt!r}"
    listed = _poll(
        ctx,
        lambda: ls.get_container_service_deployments(serviceName=name)["deployments"],
        lambda d: [(x.get("version"), x.get("state")) for x in d] == [(1, "ACTIVE")],
        f"the control deployment of {name!r} listed as version 1 ACTIVE",
    )
    assert "publicEndpoint" not in listed[0] or not listed[0]["publicEndpoint"], (
        f"a deployment sent without a public endpoint lists one: {listed[0].get('publicEndpoint')!r}"
    )

    running = _poll(
        ctx,
        lambda: ls.get_container_services(serviceName=name)["containerServices"][0],
        lambda svc: svc.get("state") == "RUNNING",
        f"container service {name!r} reaching RUNNING after the control deployment",
    )
    current = running.get("currentDeployment") or {}
    assert (current.get("version"), current.get("state")) == (1, "ACTIVE"), (
        f"the RUNNING service's currentDeployment was version/state "
        f"{(current.get('version'), current.get('state'))!r}, expected (1, 'ACTIVE')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
