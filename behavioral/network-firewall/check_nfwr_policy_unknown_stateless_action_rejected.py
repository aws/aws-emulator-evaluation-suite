"""nfwr-policy-unknown-stateless-action-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "nfwr-policy-unknown-stateless-action-rejected"
GROUP = "firewall-policy"
SERVICES = ["network-firewall"]

_BAD_ACTION = "aws:forward_to_stateful"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stateless default action outside the aws:* vocabulary is refused by code and message,
    and the rejected name stays free: the same name creates successfully afterward.
    """
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfwr-badact-")
    code, message = _error(lambda: nfw.create_firewall_policy(FirewallPolicyName=name, FirewallPolicy={
        "StatelessDefaultActions": [_BAD_ACTION],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"]}))
    expected = ("InvalidRequestException",
                f"StatelessDefaultActions is invalid, parameter: [{_BAD_ACTION}], "
                f"context: StatelessDefaultActions")
    assert (code, message) == expected, (
        f"an unknown stateless action returned {(code, message)!r}, expected {expected!r}")

    code, message = _error(lambda: nfw.describe_firewall_policy(FirewallPolicyName=name))
    expected_absent = ("ResourceNotFoundException",
                        "No object with the provided name or resource identifier was found")
    assert (code, message) == expected_absent, (
        f"the refused policy {name!r} describes anyway (got {(code, message)!r})")

    arn = _policy(ctx, nfw, name)
    doc = nfw.describe_firewall_policy(FirewallPolicyArn=arn)["FirewallPolicy"]
    assert doc == _POLICY, f"positive control created {doc!r}"


def _error(fn):
    """The (code, message) fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


# ===== helpers =====
#: A firewall measured PROVISIONING -> READY in about six minutes on real AWS and its endpoints take
#: minutes more to release; the tail is unbounded, so every wait is a poll against this deadline.
_NFW_DEADLINE_S = 1500


def _poll(probe, predicate, *, timeout_s=_NFW_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "still in use", "still exist in route table")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; raises if it never succeeds."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text or "ResourceNotFound" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what} within {budget_s}s: {last}")


#: The policy: no rule groups, both stateless defaults forward to the stateful engine.
_POLICY = {
    "StatelessDefaultActions": ["aws:forward_to_sfe"],
    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
}


def _policy(ctx, nfw, name: str) -> str:
    """A firewall policy; its cleanup retries while a firewall still references it."""
    arn = nfw.create_firewall_policy(FirewallPolicyName=name, FirewallPolicy=dict(_POLICY),
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=arn),
                                         f"firewall policy {arn}", budget_s=600.0))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
