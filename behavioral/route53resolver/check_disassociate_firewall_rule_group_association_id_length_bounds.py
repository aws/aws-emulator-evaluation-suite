"""disassociate-firewall-rule-group-association-id-length-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'disassociate-firewall-rule-group-association-id-length-bounds'
GROUP = 'validation'
SERVICES = ['route53resolver']


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An association id of 1 to 64 characters passes validation and is looked up (not found),
    while an empty id and a 65-character id are refused before any lookup.
    """
    # Length bounds are what is graded, so the client must send values under the minimum.
    r53r = ctx.client("route53resolver", config=Config(parameter_validation=False))
    at_max = "rslvr-frgassoc-" + "7" * 49
    over_max = at_max + "7"
    assert len(at_max) == 64 and len(over_max) == 65

    for value in ("a", at_max):
        code, message = _refusal(
            lambda v=value: r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=v)
        )
        assert code == "ResourceNotFoundException", (
            f"a {len(value)}-character id gave {code!r}: {message!r}"
        )
        head, sep, tail = message.partition(' Trace Id: "')
        assert head == f'[RSLVR-02025] Can’t find the resource with ID "{value}".', (
            f"a {len(value)}-character id gave message {message!r}"
        )
        assert sep and tail.endswith('"') and tail[:-1].strip(), (
            f"message {message!r} does not end with a quoted trace id"
        )

    got = _refusal(lambda: r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=""))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '' at 'firewallRuleGroupAssociationId' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == expected, f"an empty id gave {got!r}"

    got = _refusal(
        lambda: r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=over_max)
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over_max}' at 'firewallRuleGroupAssociationId' "
        "failed to satisfy constraint: Member must have length less than or equal to 64",
    )
    assert got == expected, f"a 65-character id gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
