"""new-load-balancer-carries-default-tls-policy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-load-balancer-carries-default-tls-policy"
GROUP = "tls-policies"
SERVICES = ["lightsail"]

_TAG = [{"key": "sim2real", "value": "lb-default-tls-policy"}]


def _until(ctx, read, accept, label, floor_s=30.0):
    """Read until ``accept`` holds, bounded by the check's remaining time."""
    limit = time.monotonic() + max(floor_s, min(600.0, ctx.time_left() - 120.0))
    gap = 1.0
    while True:
        current = read()
        if accept(current):
            return current
        if time.monotonic() > limit:
            raise AssertionError(f"{label} did not happen; final read {current!r}")
        time.sleep(gap)
        gap = min(gap * 2, 10.0)


def _remove(ctx, ls, name):
    """Delete load balancer ``name`` and wait for it to read as not found."""
    try:
        ls.delete_load_balancer(loadBalancerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise

    def missing():
        try:
            ls.get_load_balancer(loadBalancerName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            return True
        return False

    _until(ctx, missing, bool, f"deletion of {name}")


def _policies(ls):
    """Every TLS policy, following page tokens."""
    found, token = [], None
    for _ in range(20):
        page = ls.get_load_balancer_tls_policies(**({"pageToken": token} if token else {}))
        found.extend(page["tlsPolicies"])
        token = page.get("nextPageToken")
        if not token:
            return found
    raise AssertionError(f"TLS policy listing still paging after 20 pages ({len(found)} policies)")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A load balancer created without a TLS policy reports the one policy the policy list marks
    default, and switching it to another listed policy is what a later read returns.
    """
    ls = ctx.client("lightsail")
    lb = ctx.unique_name("sim2real-behav-lbpol-")

    policies = _policies(ls)
    defaults = [p["name"] for p in policies if p["isDefault"] is True]
    assert len(defaults) == 1, f"policies marked default: {defaults!r} of {[p['name'] for p in policies]!r}"
    for p in policies:
        for member in ("protocols", "ciphers"):
            values = p[member]
            assert isinstance(values, list) and values and all(isinstance(v, str) and v for v in values), (
                f"policy {p['name']!r} {member} is not a non-empty list of names: {values!r}"
            )
    others = sorted(p["name"] for p in policies if p["isDefault"] is False)
    assert others, f"only the default policy is listed: {[p['name'] for p in policies]!r}"

    # Registered before the create: a create the SDK retries can succeed on an unseen attempt.
    ctx.on_cleanup(lambda n=lb: _remove(ctx, ls, n))
    ls.create_load_balancer(loadBalancerName=lb, instancePort=80, tags=_TAG)
    state = _until(
        ctx,
        lambda: ls.get_load_balancer(loadBalancerName=lb)["loadBalancer"],
        lambda b: b["state"] in ("active", "active_impaired"),
        f"{lb} reaching an active state",
        floor_s=300.0,
    )
    assert state["tlsPolicyName"] == defaults[0], (
        f"new load balancer reports policy {state.get('tlsPolicyName')!r}, default is {defaults[0]!r}"
    )

    updated = ls.update_load_balancer_attribute(
        loadBalancerName=lb, attributeName="TlsPolicyName", attributeValue=others[0]
    )["operations"]
    seen = [(o["resourceName"], o["resourceType"], o["operationType"], o["operationDetails"]) for o in updated]
    assert seen == [(lb, "LoadBalancer", "UpdateLoadBalancerAttribute", "TlsPolicyName")], (
        f"the update returned operations {seen!r}"
    )
    after = _until(
        ctx,
        lambda: ls.get_load_balancer(loadBalancerName=lb)["loadBalancer"].get("tlsPolicyName"),
        lambda name: name != defaults[0],
        f"{lb} leaving the default policy",
    )
    assert after == others[0], f"after the update the load balancer reports {after!r}, set {others[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
