"""load-balancer-tls-certificate-duplicate-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balancer-tls-certificate-duplicate-name-rejected"
GROUP = "tls-certificates"
SERVICES = ["lightsail"]

_TAG = [{"key": "sim2real", "value": "lb-tls-cert-duplicate"}]


def _refused(fn):
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _wait(ctx, read, ok, label, floor_s=30.0):
    """Poll ``read`` until ``ok`` holds of its value, under the check's remaining time."""
    stop = time.monotonic() + max(floor_s, min(600.0, ctx.time_left() - 120.0))
    nap = 1.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {label}; last saw {seen!r}")
        time.sleep(nap)
        nap = min(2 * nap, 10.0)


def _drop_load_balancer(ctx, ls, name):
    """Delete the load balancer and wait until a read says it does not exist."""
    try:
        ls.delete_load_balancer(loadBalancerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return

    def absent():
        try:
            ls.get_load_balancer(loadBalancerName=name)
            return False
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise

    _wait(ctx, absent, bool, f"{name} to be deleted")


def _by_name(ls, lb):
    certs = ls.get_load_balancer_tls_certificates(loadBalancerName=lb)["tlsCertificates"]
    return {c["name"]: c["domainName"] for c in certs}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second TLS certificate under a name the load balancer already holds is refused and the
    first keeps its domain, while the same request under a new name is accepted beside it.
    """
    ls = ctx.client("lightsail")
    lb = ctx.unique_name("sim2real-behav-lbdup-")
    first = ctx.unique_name("sim2real-behav-cert-")
    other = ctx.unique_name("sim2real-behav-cert-")
    first_domain = f"{first}.example.com"
    other_domain = f"{other}.example.com"

    # Registered before the create: a create the SDK retries can succeed on an unseen attempt.
    ctx.on_cleanup(lambda n=lb: _drop_load_balancer(ctx, ls, n))
    ls.create_load_balancer(loadBalancerName=lb, instancePort=80, tags=_TAG)
    _wait(
        ctx,
        lambda: ls.get_load_balancer(loadBalancerName=lb)["loadBalancer"]["state"],
        lambda s: s in ("active", "active_impaired"),
        f"{lb} to become active",
        floor_s=300.0,
    )

    ls.create_load_balancer_tls_certificate(
        loadBalancerName=lb, certificateName=first, certificateDomainName=first_domain, tags=_TAG
    )
    _wait(ctx, lambda: _by_name(ls, lb), lambda m: first in m, f"{first} to be listed")

    refusal = _refused(
        lambda: ls.create_load_balancer_tls_certificate(
            loadBalancerName=lb, certificateName=first, certificateDomainName=other_domain, tags=_TAG
        )
    )
    want = ("InvalidInputException", f"Some names are already in use: {first}")
    assert refusal == want, f"a reused name was answered {refusal!r}"

    held = _by_name(ls, lb)
    assert held == {first: first_domain}, f"after the refusal the load balancer lists {held!r}"

    ls.create_load_balancer_tls_certificate(
        loadBalancerName=lb, certificateName=other, certificateDomainName=other_domain, tags=_TAG
    )
    both = _wait(ctx, lambda: _by_name(ls, lb), lambda m: other in m, f"{other} to be listed")
    assert both == {first: first_domain, other: other_domain}, f"the load balancer lists {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
