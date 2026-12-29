"""auth-ingress-point-smtp-login-with-a-wrong-password-rejected."""
from __future__ import annotations

import smtplib
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auth-ingress-point-smtp-login-with-a-wrong-password-rejected"
GROUP = "ingress-point"
SERVICES = ["mailmanager"]

_SETTLE_S = 300.0
_DRAIN_S = 50.0
_RESOLVE_S = 900.0
_SUBMISSION_PORT = 587
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _missing_is_done(undo):
    """A cleanup for ``undo``: ResourceNotFoundException is done, every other error raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _discard_ingress(mm, ingress_id: str):
    """Delete the ingress point and read it until AWS answers not found."""

    def call() -> None:
        try:
            mm.delete_ingress_point(IngressPointId=ingress_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        stop = time.monotonic() + _DRAIN_S
        while True:
            try:
                mm.get_ingress_point(IngressPointId=ingress_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"ingress point still readable {_DRAIN_S}s after delete")
            time.sleep(2.0)

    return call


def _host_when_active(mm, ingress_id: str) -> str:
    """The ARecord once the endpoint leaves provisioning; any state but ACTIVE fails."""
    stop = time.monotonic() + _SETTLE_S
    while True:
        got = mm.get_ingress_point(IngressPointId=ingress_id)
        if got["Status"] not in ("PROVISIONING", "UPDATING"):
            assert got["Status"] == "ACTIVE", f"ingress point settled at {got['Status']!r}"
            return got["ARecord"]
        assert time.monotonic() < stop, f"ingress point still {got['Status']!r} after {_SETTLE_S}s"
        time.sleep(2.0)


def _await_dns(host: str) -> None:
    """Poll the resolver until the published host name answers."""
    stop = time.monotonic() + _RESOLVE_S
    while True:
        try:
            socket.getaddrinfo(host, None)
            return
        except OSError:
            assert time.monotonic() < stop, f"the endpoint host did not resolve in {_RESOLVE_S}s"
            time.sleep(2.0)


def _attempt(host: str, port: int, user: str, secret: str) -> tuple:
    """``(auth reply, MAIL FROM reply)`` of one STARTTLS session; a refused login is its reply."""
    with smtplib.SMTP(host, port, timeout=30) as session:
        session.ehlo("client.example.net")
        session.starttls()
        session.ehlo("client.example.net")
        try:
            auth = session.login(user, secret)
        except smtplib.SMTPAuthenticationError as exc:
            auth = (exc.smtp_code, exc.smtp_error)
        return auth, session.mail("sender@example.net")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:native",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An AUTH ingress endpoint created with an SmtpPassword refuses SMTP AUTH with any other
    password and then refuses MAIL FROM, while the configured password logs in and may send.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress-auth.html
    """
    mm = ctx.client("mailmanager")

    rules = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-mmpw-rs-"),
        Rules=[{"Actions": [{"Drop": {}}]}],
        Tags=_TAG,
    )["RuleSetId"]
    ctx.on_cleanup(_missing_is_done(lambda r=rules: mm.delete_rule_set(RuleSetId=r)))

    policy = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmpw-tp-"),
        PolicyStatements=[],
        DefaultAction="DENY",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_missing_is_done(lambda p=policy: mm.delete_traffic_policy(TrafficPolicyId=p)))

    secret = f"Mm1-{ctx.unique_name('pw')}"[:60] + "x"
    wrong = secret[:-1] + "y"
    ingress = mm.create_ingress_point(
        IngressPointName=ctx.unique_name("sim2real-mmpw-ip-"),
        Type="AUTH",
        RuleSetId=rules,
        TrafficPolicyId=policy,
        IngressPointConfiguration={"SmtpPassword": secret},
        Tags=_TAG,
    )["IngressPointId"]
    ctx.on_cleanup(_discard_ingress(mm, ingress))

    host, port = ctx.endpoint_host(_host_when_active(mm, ingress), _SUBMISSION_PORT)
    _await_dns(host)

    auth, mail = _attempt(host, port, ingress, wrong)
    assert auth == (535, b"5.7.8 Authentication Credentials Invalid"), (
        f"AUTH with a password one character off got {auth!r}"
    )
    assert mail == (530, b"Authentication required"), (
        f"MAIL FROM after the refused AUTH got {mail!r}"
    )

    auth, mail = _attempt(host, port, ingress, secret)
    assert auth[0] == 235, f"AUTH with the configured password got {auth!r}"
    assert mail[0] == 250, f"MAIL FROM after a successful AUTH got {mail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
