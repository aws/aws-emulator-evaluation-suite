"""create-open-ingress-point-returns-the-id-every-read-resolves."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-open-ingress-point-returns-the-id-every-read-resolves"
GROUP = "ingress-point"
SERVICES = ["mailmanager"]

_SETTLE_S = 300.0
_DRAIN_S = 50.0
_LIST_S = 60.0
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _undo_unless_missing(undo):
    """Run ``undo``; only ResourceNotFoundException counts as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _gone(mm, ingress_id: str, budget_s: float) -> None:
    """Poll GetIngressPoint until it answers ResourceNotFoundException."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            state = mm.get_ingress_point(IngressPointId=ingress_id)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"ingress point still reads {state!r} {budget_s}s after its delete")
        time.sleep(2.0)


def _drop_ingress(mm, ingress_id: str):
    """A cleanup that deletes the ingress point and holds until AWS no longer finds it."""

    def call() -> None:
        try:
            mm.delete_ingress_point(IngressPointId=ingress_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _gone(mm, ingress_id, budget_s=_DRAIN_S)

    return call


def _settled(mm, ingress_id: str) -> dict:
    """The GetIngressPoint answer once provisioning ends; anything but ACTIVE fails."""
    stop = time.monotonic() + _SETTLE_S
    while True:
        got = mm.get_ingress_point(IngressPointId=ingress_id)
        if got["Status"] not in ("PROVISIONING", "UPDATING"):
            assert got["Status"] == "ACTIVE", f"ingress point settled at {got['Status']!r}"
            return got
        assert time.monotonic() < stop, f"ingress point still {got['Status']!r} after {_SETTLE_S}s"
        time.sleep(2.0)


def _rows_named(mm, name: str) -> list:
    """Every ListIngressPoints row carrying ``name``, read across all pages."""
    rows, token = [], None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        rows += [p for p in page.get("IngressPoints", []) if p["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return rows


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was accepted, expected a refusal: {out!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateIngressPoint for an OPEN endpoint returns the IngressPointId that Get and List both
    resolve to the created endpoint, and that id stops resolving once the endpoint is deleted.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")

    rule_set = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-mmid-rs-"),
        Rules=[{"Actions": [{"Drop": {}}]}],
        Tags=_TAG,
    )["RuleSetId"]
    ctx.on_cleanup(_undo_unless_missing(lambda r=rule_set: mm.delete_rule_set(RuleSetId=r)))

    policy = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmid-tp-"),
        PolicyStatements=[],
        DefaultAction="DENY",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_undo_unless_missing(lambda p=policy: mm.delete_traffic_policy(TrafficPolicyId=p)))

    name = ctx.unique_name("sim2real-mmid-ip-")
    first = mm.create_ingress_point(
        IngressPointName=name,
        Type="OPEN",
        RuleSetId=rule_set,
        TrafficPolicyId=policy,
        Tags=_TAG,
    )["IngressPointId"]
    ctx.on_cleanup(_drop_ingress(mm, first))
    assert re.fullmatch(r"inp-[0-9a-z]+", first) and len(first) <= 100, (
        f"IngressPointId has shape {first!r}, expected inp- followed by lower-case alphanumerics"
    )

    got = _settled(mm, first)
    assert got["IngressPointId"] == first, f"GetIngressPoint answered for id {got['IngressPointId']!r}"
    assert got["IngressPointName"] == name, f"name read back as {got['IngressPointName']!r}"
    assert got["Type"] == "OPEN", f"type read back as {got['Type']!r}"
    assert got["RuleSetId"] == rule_set, f"rule set read back as {got['RuleSetId']!r}"
    assert got["TrafficPolicyId"] == policy, f"traffic policy read back as {got['TrafficPolicyId']!r}"
    arn_form = (
        rf"arn:aws[a-z-]*:ses:{re.escape(ctx.region)}:{ctx.account}:"
        rf"mailmanager-ingress-point/{re.escape(first)}"
    )
    assert re.fullmatch(arn_form, got["IngressPointArn"]), (
        "IngressPointArn does not end in the returned id under this account and region"
    )
    a_record = got.get("ARecord")
    assert isinstance(a_record, str) and a_record, f"an ACTIVE public endpoint published ARecord {a_record!r}"

    stop = time.monotonic() + _LIST_S
    rows = _rows_named(mm, name)
    while not rows and time.monotonic() < stop:
        time.sleep(2.0)
        rows = _rows_named(mm, name)
    assert len(rows) == 1, f"ListIngressPoints holds {len(rows)} rows named after this create, expected 1"
    row = rows[0]
    assert row["IngressPointId"] == first, "the listed row carries a different IngressPointId"
    assert (row["Type"], row.get("ARecord")) == ("OPEN", a_record), (
        f"the listed row reads type {row['Type']!r} and a different ARecord than GetIngressPoint"
    )

    mm.delete_ingress_point(IngressPointId=first)
    _gone(mm, first, budget_s=_SETTLE_S)
    code, message = _refusal(lambda: mm.update_ingress_point(IngressPointId=first, IngressPointName=name))
    assert (code, message) == ("ResourceNotFoundException", f"Resource <{first}> does not exist"), (
        f"UpdateIngressPoint on the deleted id answered {code!r} {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
