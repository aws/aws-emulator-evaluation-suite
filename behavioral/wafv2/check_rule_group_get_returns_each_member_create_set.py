"""rule-group-get-returns-each-member-create-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-group-get-returns-each-member-create-set"
GROUP = "rule-group"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_CAPACITY = 40
_DESCRIPTION = "Blocks a probe path with a custom body, counts a header token."
_BODY_KEY = "probe-denied"
_BODIES = {_BODY_KEY: {"ContentType": "APPLICATION_JSON", "Content": '{"reason":"probe path"}'}}


def _gone(fn):
    """Run a delete; only WAFNonexistentItemException means it is already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                raise

    return run_undo


def _delete_rule_group(waf, name: str, rg_id: str) -> None:
    token = waf.get_rule_group(Name=name, Scope=_SCOPE, Id=rg_id)["LockToken"]
    waf.delete_rule_group(Name=name, Scope=_SCOPE, Id=rg_id, LockToken=token)


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _rules(prefix: str) -> list[dict]:
    return [
        {
            "Name": "block-probe-path",
            "Priority": 10,
            "Statement": {
                "ByteMatchStatement": {
                    "SearchString": b"/wp-login",
                    "FieldToMatch": {"UriPath": {}},
                    "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
                    "PositionalConstraint": "STARTS_WITH",
                }
            },
            "Action": {
                "Block": {
                    "CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": _BODY_KEY}
                }
            },
            "VisibilityConfig": _visibility(f"{prefix}-probe"),
        },
        {
            "Name": "count-scanner-header",
            "Priority": 20,
            "Statement": {
                "ByteMatchStatement": {
                    "SearchString": b"scanner",
                    "FieldToMatch": {"SingleHeader": {"Name": "user-agent"}},
                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                    "PositionalConstraint": "CONTAINS",
                }
            },
            "Action": {"Count": {}},
            "VisibilityConfig": _visibility(f"{prefix}-scanner"),
        },
    ]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetRuleGroup returns the Capacity, Description, Rules, CustomResponseBodies and
    VisibilityConfig CreateRuleGroup was given, member by member.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateRuleGroup.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-rg-")
    rules = _rules(name)

    summary = waf.create_rule_group(
        Name=name,
        Scope=_SCOPE,
        Capacity=_CAPACITY,
        Description=_DESCRIPTION,
        Rules=rules,
        VisibilityConfig=_visibility(name),
        CustomResponseBodies=_BODIES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(_gone(lambda: _delete_rule_group(waf, name, summary["Id"])))

    rg = waf.get_rule_group(Name=name, Scope=_SCOPE, Id=summary["Id"])["RuleGroup"]
    assert rg["Name"] == name, f"Name read back as {rg['Name']!r}"
    assert (rg["Id"], rg["ARN"]) == (summary["Id"], summary["ARN"]), (
        "GetRuleGroup returned a different Id or ARN than CreateRuleGroup"
    )
    assert rg["Capacity"] == _CAPACITY, f"Capacity read back as {rg['Capacity']!r}, expected {_CAPACITY}"
    assert rg.get("Description") == _DESCRIPTION, f"Description read back as {rg.get('Description')!r}"
    assert rg["VisibilityConfig"] == _visibility(name), (
        f"VisibilityConfig read back as {rg['VisibilityConfig']!r}"
    )
    assert rg.get("CustomResponseBodies") == _BODIES, (
        f"CustomResponseBodies read back as {rg.get('CustomResponseBodies')!r}"
    )

    by_name = {r["Name"]: r for r in rg["Rules"]}
    assert sorted(by_name) == sorted(r["Name"] for r in rules), f"rule names read back as {sorted(by_name)!r}"
    for want in rules:
        got = by_name[want["Name"]]
        for member in ("Priority", "Statement", "Action", "VisibilityConfig"):
            assert got.get(member) == want[member], (
                f"rule {want['Name']!r} {member} read back as {got.get(member)!r}, expected {want[member]!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
