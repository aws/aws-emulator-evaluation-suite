"""open-ingress-point-tls-policy-switches-between-required-and-optional."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "open-ingress-point-tls-policy-switches-between-required-and-optional"
GROUP = "ingress-point"
SERVICES = ["mailmanager"]

_SETTLE_S = 300.0
_DRAIN_S = 50.0
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_KEPT = ("IngressPointName", "IngressPointArn", "Type", "RuleSetId", "TrafficPolicyId", "ARecord")


def _quiet_if_missing(undo):
    """Wrap ``undo`` so only ResourceNotFoundException is taken as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _retire(mm, ingress_id: str):
    """Delete the ingress point and wait for GetIngressPoint to stop finding it."""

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
                raise AssertionError(f"ingress point was still readable {_DRAIN_S}s after delete")
            time.sleep(2.0)

    return call


def _at_rest(mm, ingress_id: str, tls: str) -> dict:
    """Poll until the endpoint is ACTIVE with ``tls`` as its policy; a FAILED or CLOSED state fails."""
    stop = time.monotonic() + _SETTLE_S
    while True:
        got = mm.get_ingress_point(IngressPointId=ingress_id)
        if got["Status"] == "ACTIVE" and got.get("TlsPolicy") == tls:
            return got
        assert got["Status"] in ("PROVISIONING", "UPDATING", "ACTIVE"), (
            f"ingress point reached {got['Status']!r} while waiting for TlsPolicy {tls!r}"
        )
        assert time.monotonic() < stop, (
            f"after {_SETTLE_S}s the endpoint reads {got['Status']!r} with TlsPolicy "
            f"{got.get('TlsPolicy')!r}, expected ACTIVE with {tls!r}"
        )
        time.sleep(2.0)


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An open ingress endpoint created with TLS REQUIRED can be switched to OPTIONAL and back
    with UpdateIngressPoint, each change settling ACTIVE with nothing else about it changed.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")

    rules = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-mmtls-rs-"),
        Rules=[{"Actions": [{"Drop": {}}]}],
        Tags=_TAG,
    )["RuleSetId"]
    ctx.on_cleanup(_quiet_if_missing(lambda r=rules: mm.delete_rule_set(RuleSetId=r)))

    policy = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmtls-tp-"),
        PolicyStatements=[],
        DefaultAction="DENY",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(_quiet_if_missing(lambda p=policy: mm.delete_traffic_policy(TrafficPolicyId=p)))

    ingress = mm.create_ingress_point(
        IngressPointName=ctx.unique_name("sim2real-mmtls-ip-"),
        Type="OPEN",
        RuleSetId=rules,
        TrafficPolicyId=policy,
        TlsPolicy="REQUIRED",
        Tags=_TAG,
    )["IngressPointId"]
    ctx.on_cleanup(_retire(mm, ingress))

    start = _at_rest(mm, ingress, "REQUIRED")
    baseline = {k: start.get(k) for k in _KEPT}

    mm.update_ingress_point(IngressPointId=ingress, TlsPolicy="OPTIONAL")
    relaxed = _at_rest(mm, ingress, "OPTIONAL")
    drift = {k: relaxed.get(k) for k in _KEPT if relaxed.get(k) != baseline[k]}
    assert not drift, f"switching TLS to OPTIONAL also changed {sorted(drift)!r}"

    mm.update_ingress_point(IngressPointId=ingress, TlsPolicy="REQUIRED")
    restored = _at_rest(mm, ingress, "REQUIRED")
    drift = {k: restored.get(k) for k in _KEPT if restored.get(k) != baseline[k]}
    assert not drift, f"switching TLS back to REQUIRED also changed {sorted(drift)!r}"
    assert restored["LastUpdatedTimestamp"] >= relaxed["LastUpdatedTimestamp"], (
        "LastUpdatedTimestamp moved backwards across the second update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
