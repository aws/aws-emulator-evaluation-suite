"""health-check-on-private-or-loopback-address-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "health-check-on-private-or-loopback-address-rejected"
GROUP = 'health-checks'
SERVICES = ['route53']


# Teardown deletes alias record sets first (a same-zone alias blocks its target's deletion) and
# raises on failure: DeleteHostedZone fails with HostedZoneNotEmpty while any non-NS/SOA record
# set remains. Zone names use `.test`, an RFC 2606 reserved TLD.

def _caller_reference():
    return f"cr-{uuid.uuid4()}"


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


def _delete_health_check(r53, hc_id):
    try:
        r53.delete_health_check(HealthCheckId=hc_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchHealthCheck":
            raise


def _create_health_check(ctx, r53, config):
    hc_id = r53.create_health_check(
        CallerReference=_caller_reference(), HealthCheckConfig=config
    )["HealthCheck"]["Id"]
    ctx.on_cleanup(lambda h=hc_id: _delete_health_check(r53, h))
    return hc_id


def _list_health_check_ids(r53):
    ids = []
    kwargs = {}
    while True:
        resp = r53.list_health_checks(**kwargs)
        ids.extend(hc["Id"] for hc in resp["HealthChecks"])
        if not resp.get("IsTruncated"):
            return set(ids)
        kwargs = {"Marker": resp["NextMarker"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Route 53 cannot check endpoints in local, private or non-routable ranges: a health check on a
    public name is accepted, health checks on RFC 1918, loopback and link-local addresses are refused.
    """
    r53 = ctx.client("route53")
    ok = _create_health_check(ctx, r53, {"Type": "HTTPS", "FullyQualifiedDomainName": "sim2real-hc-target.invalid",
                                         "Port": 443, "ResourcePath": "/"})
    assert r53.get_health_check(HealthCheckId=ok)["HealthCheck"]["Id"] == ok
    before_ids = _list_health_check_ids(r53)

    _rfc1918_msg = "Invalid parameter : PrivateIP supplied for a non private endpoint health check: {ip}"
    _forbidden_msg = "IPv4 address {ip} is forbidden"
    for ip, msg_template in (
        ("10.0.0.1", _rfc1918_msg),
        ("192.168.1.10", _rfc1918_msg),
        ("127.0.0.1", _forbidden_msg),
        ("169.254.169.254", _forbidden_msg),
    ):
        def create(ip=ip):
            hc = r53.create_health_check(CallerReference=_caller_reference(), HealthCheckConfig={
                "Type": "HTTP", "IPAddress": ip, "Port": 80, "ResourcePath": "/"})["HealthCheck"]["Id"]
            ctx.on_cleanup(lambda: _delete_health_check(r53, hc))
            return hc

        _rejected = ("InvalidInput", msg_template.format(ip=ip))
        _expect_error(create, *_rejected)
    after_ids = _list_health_check_ids(r53)
    assert after_ids == before_ids, f"no check may be created, found {after_ids - before_ids}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
