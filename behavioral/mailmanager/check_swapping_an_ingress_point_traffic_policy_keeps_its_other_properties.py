"""swapping-an-ingress-point-traffic-policy-keeps-its-other-properties."""
from __future__ import annotations

import smtplib
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "swapping-an-ingress-point-traffic-policy-keeps-its-other-properties"
GROUP = "ingress-point"
SERVICES = ["mailmanager"]

_SETTLE_S = 300.0
_DRAIN_S = 50.0
_RESOLVE_S = 900.0
_ENFORCE_S = 300.0
_SUBMISSION_PORT = 587
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_KEPT = (
    "IngressPointId", "IngressPointName", "IngressPointArn", "Type", "RuleSetId", "ARecord",
    "TlsPolicy", "NetworkConfiguration", "IngressPointAuthConfiguration", "CreatedTimestamp",
)


def _skip_missing(undo):
    """A cleanup for ``undo`` that treats ResourceNotFoundException as done and raises otherwise."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _tear_out(mm, ingress_id: str):
    """Delete the ingress point, holding until GetIngressPoint answers not found."""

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


def _active_with(mm, ingress_id: str, policy: str) -> dict:
    """Poll until the endpoint is ACTIVE and references ``policy``; FAILED or CLOSED fails."""
    stop = time.monotonic() + _SETTLE_S
    while True:
        got = mm.get_ingress_point(IngressPointId=ingress_id)
        if got["Status"] == "ACTIVE" and got.get("TrafficPolicyId") == policy:
            return got
        assert got["Status"] in ("PROVISIONING", "UPDATING", "ACTIVE"), (
            f"ingress point reached {got['Status']!r}"
        )
        assert time.monotonic() < stop, (
            f"after {_SETTLE_S}s the endpoint reads {got['Status']!r}, not ACTIVE on the expected policy"
        )
        time.sleep(2.0)


def _resolvable(host: str) -> None:
    """Wait for the published SMTP host name to resolve; its record is published after ACTIVE."""
    stop = time.monotonic() + _RESOLVE_S
    while True:
        try:
            socket.getaddrinfo(host, None)
            return
        except OSError:
            assert time.monotonic() < stop, f"the endpoint host did not resolve in {_RESOLVE_S}s"
            time.sleep(2.0)


def _rcpt_reply(host: str, port: int, user: str, secret: str, sender: str, rcpt: str) -> tuple:
    """Log in after STARTTLS and return the server's reply to one RCPT TO; no DATA is sent."""
    with smtplib.SMTP(host, port, timeout=30) as session:
        session.ehlo("client.example.net")
        session.starttls()
        session.ehlo("client.example.net")
        session.login(user, secret)
        code, reply = session.mail(sender)
        assert code == 250, f"MAIL FROM got {code} {reply!r}"
        return session.rcpt(rcpt)


@tags(
    "axis:happy-path",
    "cap:c4",
    "cap:c7",
    "concern:data-plane",
    "concern:representation",
    "dp:native",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Pointing an ingress endpoint at another traffic policy changes only its policy: every other
    property reads back unchanged, the same SMTP password still logs in, and the new policy rules RCPT.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")

    rules = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-mmswap-rs-"),
        Rules=[{"Actions": [{"Drop": {}}]}],
        Tags=_TAG,
    )["RuleSetId"]
    ctx.on_cleanup(_skip_missing(lambda r=rules: mm.delete_rule_set(RuleSetId=r)))

    open_policy = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmswap-tpa-"),
        PolicyStatements=[],
        DefaultAction="ALLOW",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_skip_missing(lambda p=open_policy: mm.delete_traffic_policy(TrafficPolicyId=p)))

    marker = ctx.unique_name("swapdeny").lower()
    guard_policy = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmswap-tpb-"),
        PolicyStatements=[{
            "Conditions": [{"StringExpression": {
                "Evaluate": {"Attribute": "RECIPIENT"},
                "Operator": "STARTS_WITH",
                "Values": [marker],
            }}],
            "Action": "DENY",
        }],
        DefaultAction="ALLOW",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_skip_missing(lambda p=guard_policy: mm.delete_traffic_policy(TrafficPolicyId=p)))

    secret = f"Mm1-{ctx.unique_name('pw')}"[:60]
    ingress = mm.create_ingress_point(
        IngressPointName=ctx.unique_name("sim2real-mmswap-ip-"),
        Type="AUTH",
        RuleSetId=rules,
        TrafficPolicyId=open_policy,
        IngressPointConfiguration={"SmtpPassword": secret},
        Tags=_TAG,
    )["IngressPointId"]
    ctx.on_cleanup(_tear_out(mm, ingress))

    before = _active_with(mm, ingress, open_policy)
    host, port = ctx.endpoint_host(before["ARecord"], _SUBMISSION_PORT)
    _resolvable(host)

    sender = "sender@example.net"
    marked = f"{marker}@example.com"
    plain = "recipient@example.com"
    code, reply = _rcpt_reply(host, port, ingress, secret, sender, marked)
    assert code == 250, f"under the allow-all policy RCPT TO the marked recipient got {code} {reply!r}"

    mm.update_ingress_point(IngressPointId=ingress, TrafficPolicyId=guard_policy)
    after = _active_with(mm, ingress, guard_policy)
    changed = sorted(k for k in _KEPT if after.get(k) != before.get(k))
    assert not changed, f"swapping the traffic policy also changed {changed!r}"

    # The data plane may pick the new policy up after the control plane reports it.
    stop, pause = time.monotonic() + _ENFORCE_S, 2.0
    code, reply = _rcpt_reply(host, port, ingress, secret, sender, marked)
    while code == 250 and time.monotonic() < stop:
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        code, reply = _rcpt_reply(host, port, ingress, secret, sender, marked)
    assert (code, reply) == (550, b"5.7.1 Delivery not authorized, message refused"), (
        f"under the swapped-in policy RCPT TO the marked recipient got {code} {reply!r}"
    )
    code, reply = _rcpt_reply(host, port, ingress, secret, sender, plain)
    assert code == 250, f"under the swapped-in policy RCPT TO an unmarked recipient got {code} {reply!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
