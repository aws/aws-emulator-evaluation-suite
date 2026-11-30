"""create-eks-anywhere-subscription-malformed-license-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-eks-anywhere-subscription-malformed-license-rejected"
GROUP = "overly-permissive"
SERVICES = ["eks"]


# sweep:never — a successful CreateEksAnywhereSubscription is a non-cancellable 12-month
# commitment billed per cluster-month. DeleteEksAnywhereSubscription accepts only an EXPIRED or
# CREATING subscription, and cancellation is an AWS Support case within 7 days of purchase.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """CreateEksAnywhereSubscription with a 5-month term fails with InvalidParameterException "term duration
    not one of: 12,36" and no subscription with that name is listed.
    """
    eks = ctx.client("eks")
    name = ctx.unique_name("sim2real-eksa-bad-")

    code, message = _expect_error(
        lambda: eks.create_eks_anywhere_subscription(
            name=name,
            term={"duration": 5, "unit": "MONTHS"},
        )
    )
    assert code == "InvalidParameterException", f"expected InvalidParameterException, got {code!r}"
    assert message == "term duration not one of: 12,36", message

    # Effect absent: no subscription was created under the attempted name.
    matches = [s for s in _list_all_subscriptions(eks) if s["name"] == name]
    assert not matches, f"a subscription named {name!r} exists despite the malformed CreateEksAnywhereSubscription call"

    # Positive control: the EKS Anywhere subscription surface itself is reachable and
    # functioning (a wholesale-broken/stubbed implementation would fail this too).
    resp = eks.list_eks_anywhere_subscriptions()
    assert "subscriptions" in resp


def _expect_error(fn):
    """Call fn, require that it raises ClientError, return (Code, Message)."""
    try:
        result = fn()
    except ClientError as err:
        error = err.response.get("Error", {})
        return error.get("Code", ""), error.get("Message", "")
    raise AssertionError(
        f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}"
    )


def _list_all_subscriptions(eks):
    out = []
    kwargs = {}
    while True:
        resp = eks.list_eks_anywhere_subscriptions(**kwargs)
        out.extend(resp.get("subscriptions", []))
        token = resp.get("nextToken")
        if not token:
            return out
        kwargs = {"nextToken": token}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
