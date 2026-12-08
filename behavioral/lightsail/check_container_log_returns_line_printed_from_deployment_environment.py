"""container-log-returns-line-printed-from-deployment-environment."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-log-returns-line-printed-from-deployment-environment"
GROUP = "containers"
SERVICES = ["lightsail"]

# AWS-published Amazon Linux 2023 image index, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_SERVICE_WAIT_S = 900.0
_LOG_WAIT_S = 300.0
_CONTAINER = "printer"


def _service(ls, name):
    found = ls.get_container_services(serviceName=name)["containerServices"]
    assert len(found) == 1, f"GetContainerServices for {name!r} returned {len(found)} services"
    return found[0]


def _poll(ctx, read, done, what, budget_s):
    """Re-read until ``done(value)`` holds; raise naming the last value when time runs out."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 120.0, 30.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _delete_service(ctx, ls, name):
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A deployment's container runs its launch command with the deployment's environment, and
    GetContainerLog returns the stdout line it printed, filtered by the term it holds.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-ls-log-")
    token = uuid.uuid4().hex

    ls.create_container_service(
        serviceName=name, power="nano", scale=1, tags=[{"key": "purpose", "value": "test"}]
    )
    ctx.on_cleanup(lambda n=name: _delete_service(ctx, ls, n))
    _poll(ctx, lambda: _service(ls, name)["state"], lambda s: s == "READY",
          f"container service {name!r} reaching READY", _SERVICE_WAIT_S)

    created = ls.create_container_service_deployment(
        serviceName=name,
        containers={
            _CONTAINER: {
                "image": _IMAGE,
                "command": ["/bin/sh", "-c", "echo printed$LINE_TOKEN; exec sleep 3600"],
                "environment": {"LINE_TOKEN": token},
            }
        },
    )["containerService"]
    nxt = created.get("nextDeployment") or {}
    assert nxt.get("version") == 1, f"the first deployment's nextDeployment was {nxt!r}"
    assert nxt["containers"][_CONTAINER]["environment"] == {"LINE_TOKEN": token}, (
        f"the deployment echoed environment {nxt['containers'][_CONTAINER].get('environment')!r}"
    )

    running = _poll(ctx, lambda: _service(ls, name), lambda s: s["state"] == "RUNNING",
                    f"container service {name!r} reaching RUNNING", _SERVICE_WAIT_S)
    current = running.get("currentDeployment") or {}
    assert (current.get("version"), current.get("state")) == (1, "ACTIVE"), (
        f"a RUNNING service's currentDeployment was version/state "
        f"{(current.get('version'), current.get('state'))!r}, expected (1, 'ACTIVE')"
    )

    deployments = _poll(
        ctx,
        lambda: ls.get_container_service_deployments(serviceName=name)["deployments"],
        lambda d: [x.get("state") for x in d] == ["ACTIVE"],
        f"GetContainerServiceDeployments of {name!r} listing one ACTIVE deployment",
        _SERVICE_WAIT_S,
    )
    listed = deployments[0]
    assert listed["version"] == 1, f"the listed deployment has version {listed['version']!r}"
    assert listed["containers"][_CONTAINER]["image"] == _IMAGE, (
        f"the listed deployment runs image {listed['containers'][_CONTAINER].get('image')!r}"
    )
    assert listed["containers"][_CONTAINER]["environment"] == {"LINE_TOKEN": token}, (
        f"the listed deployment holds environment "
        f"{listed['containers'][_CONTAINER].get('environment')!r}"
    )

    # The token is alphanumeric so the filter pattern reads it as one plain term.
    expected = f"printed{token}"
    try:
        events = _poll(
            ctx,
            lambda: ls.get_container_log(
                serviceName=name, containerName=_CONTAINER, filterPattern=expected
            )["logEvents"],
            lambda ev: len(ev) > 0,
            f"a log event holding {expected!r} in container {_CONTAINER!r}",
            _LOG_WAIT_S,
        )
    except AssertionError as exc:
        unfiltered = ls.get_container_log(serviceName=name, containerName=_CONTAINER)["logEvents"]
        tail = [e.get("message") for e in unfiltered][-5:]
        raise AssertionError(f"{exc}; the unfiltered log ends {tail!r}") from None
    messages = [e["message"] for e in events]
    assert messages == [expected], (
        f"filtered by its own term the log returned {messages!r}, expected exactly [{expected!r}]"
    )
    assert all("createdAt" in e for e in events), f"a log event lacks createdAt: {events!r}"

    other = ls.get_container_log(
        serviceName=name, containerName=_CONTAINER, filterPattern=uuid.uuid4().hex
    )["logEvents"]
    assert other == [], f"a term the container never printed matched log events {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
