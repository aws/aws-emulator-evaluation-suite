"""load-balancer-tls-certificate-listed-then-gone-after-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balancer-tls-certificate-listed-then-gone-after-delete"
GROUP = "tls-certificates"
SERVICES = ["lightsail"]

_TAG = [{"key": "sim2real", "value": "lb-tls-cert-lifecycle"}]


def _poll(ctx, read, done, what, floor_s=30.0):
    """Re-read until ``done(value)``; raise naming the last value when time runs out."""
    deadline = time.monotonic() + max(floor_s, min(600.0, ctx.time_left() - 120.0))
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _delete_load_balancer(ctx, ls, name):
    try:
        ls.delete_load_balancer(loadBalancerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise

    def gone():
        try:
            ls.get_load_balancer(loadBalancerName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"load balancer {name} deletion")


def _both_views(ls, lb):
    """(certificate list, load balancer summary), each as sorted (name, isAttached) pairs."""
    listed = ls.get_load_balancer_tls_certificates(loadBalancerName=lb)["tlsCertificates"]
    summary = ls.get_load_balancer(loadBalancerName=lb)["loadBalancer"]["tlsCertificateSummaries"]
    return (
        sorted((c["name"], c["isAttached"]) for c in listed),
        sorted((s["name"], s["isAttached"]) for s in summary),
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A load balancer's own certificate summary agrees with its certificate list: both name the
    requested certificate as not attached, and both are empty once it is deleted.
    """
    ls = ctx.client("lightsail")
    lb = ctx.unique_name("sim2real-behav-lbtls-")
    cert = ctx.unique_name("sim2real-behav-cert-")

    # Registered first: a create the SDK retries can succeed on the attempt it never sees.
    ctx.on_cleanup(lambda n=lb: _delete_load_balancer(ctx, ls, n))
    ls.create_load_balancer(loadBalancerName=lb, instancePort=80, tags=_TAG)
    _poll(
        ctx,
        lambda: ls.get_load_balancer(loadBalancerName=lb)["loadBalancer"]["state"],
        lambda s: s in ("active", "active_impaired"),
        f"load balancer {lb} reaching an active state",
        floor_s=300.0,
    )
    views = _both_views(ls, lb)
    assert views == ([], []), f"a new load balancer already holds certificates: {views!r}"

    ls.create_load_balancer_tls_certificate(
        loadBalancerName=lb,
        certificateName=cert,
        certificateDomainName=f"{cert}.example.com",
        tags=_TAG,
    )
    present = [(cert, False)]
    views = _poll(
        ctx,
        lambda: _both_views(ls, lb),
        lambda v: v[0] == present,
        f"certificate {cert} appearing in the load balancer's list",
    )
    assert views == (present, present), f"after the request the (list, summary) views were {views!r}"

    ls.delete_load_balancer_tls_certificate(loadBalancerName=lb, certificateName=cert)
    views = _poll(
        ctx,
        lambda: _both_views(ls, lb),
        lambda v: v[0] == [],
        f"certificate {cert} leaving the load balancer's list",
    )
    assert views == ([], []), f"after the delete the (list, summary) views were {views!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
