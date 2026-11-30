"""nfwr-policy-duplicate-name-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nfwr-policy-duplicate-name-rejected"
GROUP = "firewall-policy"
SERVICES = ["network-firewall"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second policy under an existing name is refused with the exact code and message, and the
    original document is untouched under the same ARN. Positive control: the first create.
    """
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfwr-duppol-")
    arn = _policy(ctx, nfw, name)

    error = _error(lambda: nfw.create_firewall_policy(FirewallPolicyName=name, FirewallPolicy={
        "StatelessDefaultActions": ["aws:pass"], "StatelessFragmentDefaultActions": ["aws:pass"]}))
    assert error["Code"] == "InvalidRequestException", (
        f"a duplicate policy name returned {error['Code']!r}, expected InvalidRequestException")
    expected_message = "A resource with the specified name already exists"
    assert error["Message"] == expected_message, (
        f"expected the message {expected_message!r}, got {error['Message']!r}")
    kept = nfw.describe_firewall_policy(FirewallPolicyName=name)
    assert kept["FirewallPolicyResponse"]["FirewallPolicyArn"] == arn, (
        f"{name!r} now resolves to {kept['FirewallPolicyResponse']['FirewallPolicyArn']!r}")
    assert kept["FirewallPolicy"] == _POLICY, (
        f"the refused duplicate rewrote the policy to {kept['FirewallPolicy']!r}")


def _error(fn) -> dict:
    """The AWS error dict (Code, Message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not_found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


#: The policy: no rule groups, both stateless defaults forward to the stateful engine.
_POLICY = {
    "StatelessDefaultActions": ["aws:forward_to_sfe"],
    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
}


def _policy(ctx, nfw, name: str) -> str:
    """A firewall policy, tagged for cleanup discovery."""
    arn = nfw.create_firewall_policy(
        FirewallPolicyName=name, FirewallPolicy=dict(_POLICY),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(_teardown(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=arn),
                              "ResourceNotFoundException"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
