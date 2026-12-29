"""closed-ingress-point-refuses-smtp-until-reopened."""
from __future__ import annotations

import re
import smtplib
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "closed-ingress-point-refuses-smtp-until-reopened"
GROUP = "ingress-status"
SERVICES = ["mailmanager"]

_STATUS_BUDGET_S = 300.0
_DNS_BUDGET_S = 900.0
_GONE_BUDGET_S = 240.0
_SUBMISSION_PORT = 587


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found code counts as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_ingress_point_and_wait(mm, ingress_point_id: str):
    """Delete the ingress point, then read it until AWS answers not-found."""

    def run_undo() -> None:
        try:
            mm.delete_ingress_point(IngressPointId=ingress_point_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + _GONE_BUDGET_S
        while True:
            try:
                mm.get_ingress_point(IngressPointId=ingress_point_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"ingress point still readable {_GONE_BUDGET_S}s after delete")
            time.sleep(2.0)

    return run_undo


def _poll_status(mm, ingress_point_id: str, want: str, budget_s: float, ctx) -> dict:
    """GetIngressPoint until the status leaves its transitional values; raises unless it is ``want``."""
    left = ctx.time_left()
    budget_s = budget_s if left is None else max(30.0, min(budget_s, left - 120))
    deadline = time.monotonic() + budget_s
    while True:
        got = mm.get_ingress_point(IngressPointId=ingress_point_id)
        if got["Status"] not in ("PROVISIONING", "UPDATING", "DEPROVISIONING"):
            assert got["Status"] == want, f"ingress point settled in {got['Status']!r}, expected {want!r}"
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"ingress point still {got['Status']!r} after {budget_s}s, expected {want!r}")
        time.sleep(2.0)


def _resolve(host: str, budget_s: float) -> None:
    """Wait until the published SMTP host name resolves; its record is published after creation."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            socket.getaddrinfo(host, None)
            return
        except OSError:
            if time.monotonic() > deadline:
                raise AssertionError(f"the published SMTP host did not resolve within {budget_s}s")
            time.sleep(2.0)


def _submit(host: str, port: int, user: str, password: str, sender: str, rcpt: str) -> tuple:
    """The reply that ends one authenticated submission up to RCPT TO; no message data is sent."""
    smtp = smtplib.SMTP(host, port, timeout=30)
    try:
        smtp.ehlo("sim2real-behav-mm-closed")
        smtp.starttls()
        smtp.ehlo("sim2real-behav-mm-closed")
        smtp.login(user, password)
        code, text = smtp.mail(sender)
        if code != 250:
            return ("MAIL", code, text)
        return ("RCPT", *smtp.rcpt(rcpt))
    finally:
        smtp.close()


def _submit_until(submit, want: tuple, budget_s: float = 120.0) -> tuple:
    """Submit until the reply is ``want``, bounded; a status change may reach SMTP after the read."""
    deadline = time.monotonic() + budget_s
    for _ in range(10):
        got = submit()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2.0)
    return got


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
    """An ingress point updated to CLOSED refuses SMTP submissions that it accepted while ACTIVE,
    and accepts them again once it is updated back to ACTIVE.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")
    label = [{"Key": "sim2real", "Value": "ingress-closed"}]

    rule_set_id = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-behav-mm-clrs-"),
        Rules=[{"Name": "discard", "Actions": [{"Drop": {}}]}],
        Tags=label,
    )["RuleSetId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_rule_set(RuleSetId=rule_set_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"rs-[a-z0-9]+", rule_set_id), f"RuleSetId of {len(rule_set_id)} chars lacks the rs- form"

    traffic_policy_id = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-behav-mm-cltp-"),
        PolicyStatements=[{
            "Conditions": [{"StringExpression": {
                "Evaluate": {"Attribute": "RECIPIENT"},
                "Operator": "ENDS_WITH",
                "Values": ["@example.com"],
            }}],
            "Action": "ALLOW",
        }],
        DefaultAction="DENY",
        Tags=label,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_traffic_policy(TrafficPolicyId=traffic_policy_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"tp-[a-z0-9]+", traffic_policy_id), (
        f"TrafficPolicyId of {len(traffic_policy_id)} chars lacks the tp- form"
    )

    password = f"Sim2real{ctx.unique_name('')}Zz9!"
    ingress_point_id = mm.create_ingress_point(
        IngressPointName=ctx.unique_name("sim2real-behav-mm-clip-"),
        Type="AUTH",
        RuleSetId=rule_set_id,
        TrafficPolicyId=traffic_policy_id,
        IngressPointConfiguration={"SmtpPassword": password},
        TlsPolicy="FIPS",
        Tags=label,
    )["IngressPointId"]
    ctx.on_cleanup(_delete_ingress_point_and_wait(mm, ingress_point_id))
    assert re.fullmatch(r"inp-[a-z0-9]+", ingress_point_id), (
        f"IngressPointId of {len(ingress_point_id)} chars lacks the inp- form"
    )

    active = _poll_status(mm, ingress_point_id, "ACTIVE", _STATUS_BUDGET_S, ctx)
    host, port = ctx.endpoint_host(active["ARecord"], _SUBMISSION_PORT)
    left = ctx.time_left()
    _resolve(host, _DNS_BUDGET_S if left is None else max(30.0, min(_DNS_BUDGET_S, left - 400)))

    sender = f"{ctx.unique_name('sim2real-behav-mm-from-')}@example.net"
    recipient = f"{ctx.unique_name('sim2real-behav-mm-to-')}@example.com"

    def submit() -> tuple:
        return _submit(host, port, ingress_point_id, password, sender, recipient)

    accepted = ("RCPT", 250, b"Ok")
    refused = ("MAIL", 550, b"5.7.1 Delivery not authorized, message refused")

    opened = _submit_until(submit, accepted)
    assert opened == accepted, f"the ACTIVE ingress point answered {opened!r}, expected {accepted!r}"

    mm.update_ingress_point(IngressPointId=ingress_point_id, StatusToUpdate="CLOSED")
    _poll_status(mm, ingress_point_id, "CLOSED", _STATUS_BUDGET_S, ctx)
    closed = _submit_until(submit, refused)
    assert closed == refused, f"the CLOSED ingress point answered {closed!r}, expected {refused!r}"

    mm.update_ingress_point(IngressPointId=ingress_point_id, StatusToUpdate="ACTIVE")
    _poll_status(mm, ingress_point_id, "ACTIVE", _STATUS_BUDGET_S, ctx)
    reopened = _submit_until(submit, accepted)
    assert reopened == accepted, f"the reopened ingress point answered {reopened!r}, expected {accepted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
