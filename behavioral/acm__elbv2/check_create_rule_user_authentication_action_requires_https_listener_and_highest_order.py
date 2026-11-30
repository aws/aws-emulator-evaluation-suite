"""create-rule-user-authentication-action-requires-https-listener-and-highest-order."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rule-user-authentication-action-requires-https-listener-and-highest-order"
GROUP = "listener-rule-validation"
SERVICES = ["acm", "elbv2"]

_THROTTLE_CODES = frozenset({
    "Throttling", "ThrottlingException", "RequestLimitExceeded",
    "RequestThrottled", "TooManyRequestsException",
})

_HTTP_LISTENER_ONLY = (
    "InvalidLoadBalancerAction",
    "Actions of type 'authenticate-oidc' are supported only on HTTPS listeners",
)
_FORWARD_NOT_LAST = (
    "InvalidLoadBalancerAction",
    "An action of type 'forward' must have a higher order than all other actions",
)


def expect_error(fn, code, message, attempts: int = 5):
    """Assert ``fn()`` raises exactly ``(code, message)``, retried through a throttle."""
    delays = [3, 6, 12, 24, 30]
    for attempt in range(attempts):
        try:
            result = fn()
        except ClientError as exc:
            got_code = exc.response["Error"].get("Code")
            if got_code in _THROTTLE_CODES:
                time.sleep(delays[min(attempt, len(delays) - 1)])
                continue
            got = (got_code, exc.response["Error"].get("Message"))
            assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
            return
        raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")
    raise AssertionError(f"still throttled after {attempts} attempts")


def _self_signed_certificate(host: str):
    """A fresh self-signed RSA-2048 certificate and key, generated in this process."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _oidc_action(order: int, uid: str) -> dict:
    """A syntactically valid authenticate-oidc action; its IdP is never actually dialed here."""
    return {
        "Type": "authenticate-oidc",
        "Order": order,
        "AuthenticateOidcConfig": {
            "Issuer": "https://idp.example.com",
            "AuthorizationEndpoint": "https://idp.example.com/authorize",
            "TokenEndpoint": "https://idp.example.com/token",
            "UserInfoEndpoint": "https://idp.example.com/userinfo",
            "ClientId": f"{uid}-client",
            "ClientSecret": f"{uid}-secret",
        },
    }


def _wait_for_active(elb, lb_arn: str, timeout_s: float = 300.0, interval_s: float = 5.0):
    deadline = time.monotonic() + timeout_s
    while True:
        lb = elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
        code = lb["State"]["Code"]
        if code == "active":
            return
        if code == "failed":
            raise AssertionError(f"load balancer entered failed state: {lb['State'].get('Reason')}")
        if time.monotonic() >= deadline:
            raise AssertionError(f"load balancer did not reach active within {timeout_s}s (last state {code!r})")
        time.sleep(interval_s)


def _rule_priorities(elb, listener_arn: str) -> set:
    priorities = set()
    for page in elb.get_paginator("describe_rules").paginate(ListenerArn=listener_arn):
        priorities.update(r["Priority"] for r in page["Rules"])
    return priorities


def _delete_certificate(acm, cert_arn: str, attempts: int = 24, interval_s: float = 10.0) -> None:
    for _ in range(attempts):
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException":
                raise
            time.sleep(interval_s)
    raise AssertionError(f"certificate still in use after {attempts * interval_s:.0f}s, not deleted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRule refuses an authenticate-oidc action on an HTTP listener, and on an HTTPS
    listener refuses one whose Order is lower than a paired forward action's, while the same
    actions with the forward action's Order raised above it are accepted.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-action-types.html
    """
    acm = ctx.client("acm")
    elb = ctx.client("elbv2")

    uid = ctx.unique_name("sim2real-behav-oidc-")
    host = f"{uid}.example.com"
    cert_pem, key_pem = _self_signed_certificate(host)
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem,
                                       Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, cert_arn))

    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the run's network has {len(net.subnet_ids)} subnet(s), an ALB needs two"

    lb_arn = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-behav-oidclb-")[:32].rstrip("-"),
        Subnets=subnets, Scheme="internal", Type="application",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: elb.delete_load_balancer(LoadBalancerArn=lb_arn))
    _wait_for_active(elb, lb_arn)

    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-behav-oidctg-")[:32].rstrip("-"),
        Protocol="HTTP", Port=80, VpcId=net.vpc_id, TargetType="ip",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: elb.delete_target_group(TargetGroupArn=tg_arn))

    http_listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: elb.delete_listener(ListenerArn=http_listener_arn))

    https_listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTPS", Port=443, Certificates=[{"CertificateArn": cert_arn}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: elb.delete_listener(ListenerArn=https_listener_arn))

    forward = {"Type": "forward", "TargetGroupArn": tg_arn}

    # (1) An HTTP listener never accepts a user-authentication action.
    expect_error(
        lambda: elb.create_rule(
            ListenerArn=http_listener_arn, Priority=1,
            Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/auth"]}}],
            Actions=[_oidc_action(1, uid), dict(forward, Order=2)],
        ),
        *_HTTP_LISTENER_ONLY,
    )
    assert _rule_priorities(elb, http_listener_arn) == {"default"}, (
        f"the refused rule still appears on the HTTP listener: {_rule_priorities(elb, http_listener_arn)!r}"
    )

    # (2) On an HTTPS listener, the forward action must carry the HIGHEST Order: giving it a
    #     lower Order than the authenticate-oidc action it accompanies is refused, by Order, not
    #     by the actions' position in the list.
    expect_error(
        lambda: elb.create_rule(
            ListenerArn=https_listener_arn, Priority=1,
            Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/order-a"]}}],
            Actions=[_oidc_action(2, uid), dict(forward, Order=1)],
        ),
        *_FORWARD_NOT_LAST,
    )
    assert _rule_priorities(elb, https_listener_arn) == {"default"}, (
        f"the refused rule still appears on the HTTPS listener: {_rule_priorities(elb, https_listener_arn)!r}"
    )

    # (3) Positive control: the identical two actions, with the forward action's Order raised
    #     above the authenticate-oidc action's, are accepted.
    created = elb.create_rule(
        ListenerArn=https_listener_arn, Priority=2,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/order-b"]}}],
        Actions=[dict(forward, Order=2), _oidc_action(1, uid)],
    )["Rules"][0]
    ctx.on_cleanup(lambda arn=created["RuleArn"]: elb.delete_rule(RuleArn=arn))

    # An independent read -- DescribeRules, not the CreateRule response -- confirms the stored
    # rule still carries the forward action at the higher Order.
    stored = elb.describe_rules(RuleArns=[created["RuleArn"]])["Rules"][0]
    by_order = {a["Order"]: a["Type"] for a in stored["Actions"]}
    assert by_order == {1: "authenticate-oidc", 2: "forward"}, (
        f"the accepted rule's stored actions are {by_order!r}, expected order 1 authenticate-oidc "
        "and order 2 forward"
    )
    assert _rule_priorities(elb, https_listener_arn) == {"2", "default"}, (
        f"the HTTPS listener lists {_rule_priorities(elb, https_listener_arn)!r}, expected "
        "exactly the accepted rule and the default"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
