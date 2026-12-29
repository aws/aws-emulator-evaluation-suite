"""rule-group-dry-run-update-with-superseded-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-group-dry-run-update-with-superseded-token-rejected"
GROUP = "rule-groups"
SERVICES = ["network-firewall"]

_TOKEN = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _ports(port: str) -> dict:
    return {"RulesSource": {"StatefulRules": [{
        "Action": "DROP",
        "Header": {
            "Protocol": "TCP", "Source": "ANY", "SourcePort": "ANY", "Direction": "FORWARD",
            "Destination": "198.51.100.0/24", "DestinationPort": port,
        },
        "RuleOptions": [{"Keyword": "sid", "Settings": ["7"]}],
    }]}}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the dry run with a superseded token was accepted: {answer!r}")


def _delete_group(nfw, name: str) -> None:
    """Delete the rule group and wait until it is gone or reads DELETING."""
    try:
        nfw.delete_rule_group(RuleGroupName=name, Type="STATEFUL")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            got = nfw.describe_rule_group(RuleGroupName=name, Type="STATEFUL")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        status = got["RuleGroupResponse"].get("RuleGroupStatus")
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"rule group {name} still reads {status!r} 120 s after its delete")
        time.sleep(2.0)


def _state(nfw, name: str) -> tuple[str, str, str]:
    """``(destination port, description, update token)`` the rule group describes now."""
    got = nfw.describe_rule_group(RuleGroupName=name, Type="STATEFUL")
    port = got["RuleGroup"]["RulesSource"]["StatefulRules"][0]["Header"]["DestinationPort"]
    return port, got["RuleGroupResponse"].get("Description", ""), got["UpdateToken"]


def _answers(dry: dict, name: str, description: str, token: str) -> None:
    """Assert a dry-run answer describes the requested change and a token as an update would issue."""
    got = dry["UpdateToken"]
    assert _TOKEN.fullmatch(got), f"the dry run returned update token {got!r}"
    assert got != token, "the dry run answered with the current token, not a newly issued one"
    resp = dry["RuleGroupResponse"]
    assert (resp.get("RuleGroupName"), resp.get("Description")) == (name, description), (
        f"the dry run answered {resp.get('RuleGroupName')!r} with {resp.get('Description')!r}"
    )


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A dry-run UpdateRuleGroup changes neither the rules nor the update token, so the same token
    still applies; a dry run holding a superseded token is refused with InvalidTokenException.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_UpdateRuleGroup.html
    """
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfw-rgdry-")

    created = nfw.create_rule_group(
        RuleGroupName=name, Type="STATEFUL", Capacity=10, RuleGroup=_ports("445"),
        Description="port 445", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _delete_group(nfw, n))
    t0 = created["UpdateToken"]
    assert _TOKEN.fullmatch(t0), f"create returned update token {t0!r}"

    dry = nfw.update_rule_group(
        RuleGroupName=name, Type="STATEFUL", UpdateToken=t0, RuleGroup=_ports("3389"),
        Description="port 3389", DryRun=True,
    )
    _answers(dry, name, "port 3389", t0)
    assert _state(nfw, name) == ("445", "port 445", t0), (
        f"the dry run changed the rule group to {_state(nfw, name)!r}"
    )

    real = nfw.update_rule_group(
        RuleGroupName=name, Type="STATEFUL", UpdateToken=t0, RuleGroup=_ports("3389"),
        Description="port 3389",
    )
    t1 = real["UpdateToken"]
    assert _TOKEN.fullmatch(t1) and t1 != t0, f"the update after the dry run issued {t1!r}"
    after = _state(nfw, name)
    assert after == ("3389", "port 3389", t1), f"the real update left the rule group at {after!r}"

    got = _refusal(lambda: nfw.update_rule_group(
        RuleGroupName=name, Type="STATEFUL", UpdateToken=t0, RuleGroup=_ports("22"),
        Description="port 22", DryRun=True,
    ))
    assert got == ("InvalidTokenException", "Update token isn't valid."), (
        f"a dry run holding a superseded token was answered {got!r}"
    )
    held = _state(nfw, name)
    assert held == ("3389", "port 3389", t1), f"the refused dry run left the rule group at {held!r}"

    current = nfw.update_rule_group(
        RuleGroupName=name, Type="STATEFUL", UpdateToken=t1, RuleGroup=_ports("22"),
        Description="port 22", DryRun=True,
    )
    _answers(current, name, "port 22", t1)
    assert _state(nfw, name) == held, "the accepted dry run changed the rule group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
