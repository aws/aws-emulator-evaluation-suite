"""load-balancer-cookie-duration-non-integer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balancer-cookie-duration-non-integer-rejected"
GROUP = "validation"
SERVICES = ["lightsail"]

_COOKIE = "SessionStickiness_LB_CookieDurationSeconds"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(ctx, read, done, what: str, floor_s: float = 30.0):
    """Re-read until ``done(value)`` holds, within the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 120.0)
    last = None
    while time.monotonic() < deadline:
        last = read()
        if done(last):
            return last
        time.sleep(2.0)
    raise AssertionError(f"{what} never held; last read {last!r}")


def _delete_lb(ls, name: str) -> None:
    ls.delete_load_balancer(loadBalancerName=name)
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            ls.get_load_balancer(loadBalancerName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"load balancer {name} still readable 45 s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A load balancer stores a valid attribute update but refuses a non-integer cookie duration,
    leaving the stored duration as it was; the same attribute with an integer is then accepted.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_UpdateLoadBalancerAttribute.html
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-lslb-")

    ls.create_load_balancer(
        loadBalancerName=name, instancePort=80, ipAddressType="ipv4",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_lb(ls, name), "NotFoundException"))

    def read():
        return ls.get_load_balancer(loadBalancerName=name)["loadBalancer"]

    _poll(ctx, read, lambda b: b["state"] in ("active", "active_impaired"),
          "the load balancer leaving provisioning")

    done = ls.update_load_balancer_attribute(
        loadBalancerName=name, attributeName="HealthCheckPath", attributeValue="/healthz",
    )["operations"]
    assert [(o["resourceName"], o["operationType"]) for o in done] == [
        (name, "UpdateLoadBalancerAttribute")
    ], f"health check update reported operations {done!r}"
    lb = _poll(ctx, read, lambda b: b.get("healthCheckPath") == "/healthz",
               "the health check path reading back as /healthz")
    before = lb["configurationOptions"].get(_COOKIE)
    assert before is not None and before.isdigit(), (
        f"stored cookie duration was {before!r}, expected an integer string"
    )

    got = _refusal(lambda: ls.update_load_balancer_attribute(
        loadBalancerName=name, attributeName=_COOKIE, attributeValue="not-a-number",
    ))
    assert got == (
        "InvalidInputException",
        f"The given attributeValue 'not-a-number' is invalid for {_COOKIE}.",
    ), f"non-integer cookie duration answered {got!r}"
    after = read()["configurationOptions"].get(_COOKIE)
    assert after == before, f"refused update changed the cookie duration {before!r} -> {after!r}"

    wanted = "3600" if before != "3600" else "7200"
    ls.update_load_balancer_attribute(
        loadBalancerName=name, attributeName=_COOKIE, attributeValue=wanted,
    )
    stored = _poll(ctx, read, lambda b: b["configurationOptions"].get(_COOKIE) == wanted,
                   f"the cookie duration reading back as {wanted}")
    assert stored["healthCheckPath"] == "/healthz", (
        f"a later attribute update reset the health check path to {stored['healthCheckPath']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
