"""address-list-gated-traffic-policy-admits-only-listed-recipients."""
from __future__ import annotations

import smtplib
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "address-list-gated-traffic-policy-admits-only-listed-recipients"
GROUP = "ingress-delivery"
SERVICES = ["mailmanager"]

_SUBMISSION_PORT = 587
_ACTIVE_WAIT_S = 240.0
_RESOLVE_WAIT_S = 900.0
_DELETE_WAIT_S = 240.0
_REFUSAL = b"5.7.1 Delivery not authorized, message refused"


def _deadline(ctx, budget_s: float) -> float:
    """A monotonic deadline at ``budget_s`` from now, pulled in to what the runner still allows."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 10.0, 1.0))
    return time.monotonic() + budget_s


def _pause(attempt: int) -> None:
    """Back off between reads: 1 s first, doubling to at most 10 s."""
    time.sleep(min(2.0 ** attempt, 10.0))


def _swallow_missing(delete, code: str):
    """Cleanup calling ``delete``; only ``code`` (already gone) is tolerated, anything else raises."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return undo


def _delete_ingress_and_wait(ctx, mm, ingress_point_id: str):
    """Cleanup deleting the ingress point, then polling until it is gone before its policy is deleted."""

    def undo() -> None:
        try:
            mm.delete_ingress_point(IngressPointId=ingress_point_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        stop_at = _deadline(ctx, _DELETE_WAIT_S)
        attempt = 0
        while time.monotonic() < stop_at:
            try:
                mm.get_ingress_point(IngressPointId=ingress_point_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            _pause(attempt)
            attempt += 1
        raise AssertionError("ingress point was still readable when its deletion wait ran out")

    return undo


def _active_a_record(ctx, mm, ingress_point_id: str) -> str:
    """The ingress point's A record once it leaves provisioning; any state but ACTIVE fails."""
    stop_at = _deadline(ctx, _ACTIVE_WAIT_S)
    attempt = 0
    while True:
        point = mm.get_ingress_point(IngressPointId=ingress_point_id)
        state = point["Status"]
        if state == "ACTIVE":
            return point["ARecord"]
        assert state in ("PROVISIONING", "UPDATING"), f"ingress point settled in {state!r}, not ACTIVE"
        assert time.monotonic() < stop_at, f"ingress point still {state!r} when its wait ran out"
        _pause(attempt)
        attempt += 1


def _await_resolvable(ctx, host: str) -> None:
    """Block until ``host`` resolves; the ingress A record is published shortly after ACTIVE."""
    stop_at = _deadline(ctx, _RESOLVE_WAIT_S)
    attempt = 0
    while True:
        try:
            socket.getaddrinfo(host, None)
            return
        except OSError:
            assert time.monotonic() < stop_at, "ingress host did not resolve before its wait ran out"
            _pause(attempt)
            attempt += 1


def _recipient_reply(host: str, port: int, user: str, secret: str, sender: str, rcpt: str):
    """(code, text) the ingress answers to RCPT TO ``rcpt`` in a fresh authenticated session; no DATA is sent."""
    with smtplib.SMTP(host, port, timeout=30) as session:
        session.ehlo("sim2real-behav-mm-al-gate")
        session.starttls()
        session.ehlo("sim2real-behav-mm-al-gate")
        session.login(user, secret)
        session.mail(sender)
        reply = session.rcpt(rcpt)
        session.rset()
        return reply


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:native",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A default-deny traffic policy whose only allow statement tests recipient membership in an
    address list accepts RCPT TO for a registered member and refuses an unregistered recipient with
    SMTP 550 and the documented 5.7.1 text.
    """
    mm = ctx.client("mailmanager")
    token = ctx.unique_name("")
    member = f"success+member{token}@simulator.amazonses.com"
    outsider = f"success+outsider{token}@simulator.amazonses.com"
    sender = f"success+sender{token}@simulator.amazonses.com"

    list_id = mm.create_address_list(
        AddressListName=ctx.unique_name("sim2real-behav-mm-algate-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AddressListId"]
    ctx.on_cleanup(_swallow_missing(lambda: mm.delete_address_list(AddressListId=list_id),
                                    "ResourceNotFoundException"))
    list_arn = mm.get_address_list(AddressListId=list_id)["AddressListArn"]
    mm.register_member_to_address_list(AddressListId=list_id, Address=member)
    stored = mm.get_member_of_address_list(AddressListId=list_id, Address=member)["Address"]
    assert stored == member, f"the registered member reads back as {stored!r}, expected {member!r}"

    rule_set_id = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-behav-mm-algate-rs-"),
        Rules=[{"Name": "discard", "Actions": [{"Drop": {}}]}],
    )["RuleSetId"]
    ctx.on_cleanup(_swallow_missing(lambda: mm.delete_rule_set(RuleSetId=rule_set_id),
                                    "ResourceNotFoundException"))

    policy_id = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-behav-mm-algate-tp-"),
        DefaultAction="DENY",
        PolicyStatements=[{
            "Action": "ALLOW",
            "Conditions": [{"BooleanExpression": {
                "Evaluate": {"IsInAddressList": {"Attribute": "RECIPIENT", "AddressLists": [list_arn]}},
                "Operator": "IS_TRUE",
            }}],
        }],
    )["TrafficPolicyId"]
    ctx.on_cleanup(_swallow_missing(lambda: mm.delete_traffic_policy(TrafficPolicyId=policy_id),
                                    "ResourceNotFoundException"))

    secret = f"Gate{token}Sim2real#9"
    ingress_point_id = mm.create_ingress_point(
        IngressPointName=ctx.unique_name("sim2real-behav-mm-algate-ip-"),
        Type="AUTH",
        RuleSetId=rule_set_id,
        TrafficPolicyId=policy_id,
        IngressPointConfiguration={"SmtpPassword": secret},
    )["IngressPointId"]
    ctx.on_cleanup(_delete_ingress_and_wait(ctx, mm, ingress_point_id))

    host, port = ctx.endpoint_host(_active_a_record(ctx, mm, ingress_point_id), _SUBMISSION_PORT)
    _await_resolvable(ctx, host)

    code, text = _recipient_reply(host, port, ingress_point_id, secret, sender, member)
    assert code == 250, f"RCPT TO the listed member answered {code} {text!r}, expected 250"

    code, text = _recipient_reply(host, port, ingress_point_id, secret, sender, outsider)
    assert (code, text) == (550, _REFUSAL), (
        f"RCPT TO an address absent from the list answered {code} {text!r}, expected 550 {_REFUSAL!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
