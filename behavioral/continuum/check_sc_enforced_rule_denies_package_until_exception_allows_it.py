"""sc-enforced-rule-denies-package-until-exception-allows-it."""
from __future__ import annotations

import datetime
import re
import time


from behavioral_harness import tags

CHECK = "sc-enforced-rule-denies-package-until-exception-allows-it"
GROUP = "permission-boundary"
SERVICES = ["continuum"]

RULE_ID = "deny-probe-package"
# Decisions are listed newest first; a fresh one may take a moment to appear in the listing.
_LISTING_S = 60.0


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:continuum-customer-supply-chain-policy",
)
def run(ctx) -> None:
    """A package an ENFORCE rule matches is decided DENY with that rule as evidence; once an ACTIVE
    exception covers the package and rule, the same package is decided ALLOW with the exception as
    evidence, while the earlier decision still reads DENY.
    """
    continuum = ctx.client("continuum")
    package = ctx.unique_name("sim2real-probe-continuum-pkg-")
    purl = f"pkg:npm/{package}@1.0.0"

    created = continuum.create_supply_chain_policy(
        policy={
            "name": ctx.unique_name("sim2real-probe-continuum-pol-"),
            "rules": [
                {
                    "ruleId": RULE_ID,
                    "enforcementMode": "ENFORCE",
                    "denyWhen": {
                        "allOf": [
                            {
                                "signal": "PACKAGE_IDENTITY",
                                "operator": "MATCHES",
                                "value": {"packageIdentity": {"ecosystem": "npm", "name": package}},
                            }
                        ]
                    },
                }
            ],
        }
    )
    policy_id = created["id"]
    ctx.on_cleanup(lambda: continuum.delete_supply_chain_policy(id=policy_id))
    policy_arn = created["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:continuum:{re.escape(ctx.region)}:{ctx.account}:supply-chain-policy/{policy_id}",
        policy_arn,
    ), f"CreateSupplyChainPolicy returned arn {policy_arn!r}"

    denied = continuum.create_package_decision(purl=purl)
    denied_id = denied["decisionId"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", denied_id), f"decisionId {denied_id!r} is off its pattern"
    got = {k: denied[k] for k in ("canonicalPurl", "evaluatedAction", "enforcementAction", "enforcementMode", "reason")}
    assert got == {
        "canonicalPurl": purl,
        "evaluatedAction": "DENY",
        "enforcementAction": "DENY",
        "enforcementMode": "ENFORCE",
        "reason": "POLICY_RULE_MATCHED",
    }, f"a package the ENFORCE rule matches was decided {got!r}"
    evidence = continuum.list_decision_evidence(decisionId=denied_id)["evidence"]
    assert evidence == [
        {"policyRuleMatch": {"policyArn": policy_arn, "ruleId": RULE_ID, "enforcementMode": "ENFORCE"}}
    ], f"the denial's evidence is {evidence!r}"

    expires = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)).replace(microsecond=0)
    exc = continuum.create_supply_chain_policy_exception(
        exception={
            "name": ctx.unique_name("sim2real-probe-continuum-exc-"),
            "policyArn": policy_arn,
            "ruleIds": [RULE_ID],
            "package": {"ecosystem": "npm", "name": package, "version": "1.0.0"},
            "justification": "sim2real probe exception",
            "expiresAt": expires,
        }
    )
    exception_id = exc["id"]
    ctx.on_cleanup(lambda: continuum.delete_supply_chain_policy_exception(id=exception_id))
    exception_arn = exc["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:continuum:{re.escape(ctx.region)}:{ctx.account}:supply-chain-policy-exception/{exception_id}",
        exception_arn,
    ), f"CreateSupplyChainPolicyException returned arn {exception_arn!r}"
    assert exc["status"] == "ACTIVE", f"a new exception expiring in 30 days is {exc['status']!r}"

    allowed = continuum.create_package_decision(purl=purl)
    allowed_id = allowed["decisionId"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", allowed_id), f"decisionId {allowed_id!r} is off its pattern"
    assert allowed_id != denied_id, "the second decision reused the first decision's id"
    got = {k: allowed[k] for k in ("evaluatedAction", "enforcementAction", "enforcementMode", "reason")}
    assert got == {
        "evaluatedAction": "ALLOW",
        "enforcementAction": "ALLOW",
        "enforcementMode": "NONE",
        "reason": "NO_DENY_MATCH",
    }, f"the excepted package was decided {got!r}"
    evidence = continuum.list_decision_evidence(decisionId=allowed_id)["evidence"]
    assert evidence == [
        {"policyRuleMatch": {"policyArn": policy_arn, "ruleId": RULE_ID, "enforcementMode": "ENFORCE"}},
        {"policyException": {"exceptionArn": exception_arn, "policyArn": policy_arn, "ruleIds": [RULE_ID]}},
    ], f"the allowed decision's evidence is {evidence!r}"

    earlier = continuum.get_package_decision(decisionId=denied_id)
    assert (earlier["evaluatedAction"], earlier["reason"]) == ("DENY", "POLICY_RULE_MATCHED"), (
        f"the earlier decision now reads {earlier['evaluatedAction']!r} {earlier['reason']!r}"
    )
    listed = _listed(ctx, continuum, {denied_id, allowed_id})
    assert {i: listed[i]["evaluatedAction"] for i in (denied_id, allowed_id)} == {
        denied_id: "DENY",
        allowed_id: "ALLOW",
    }, f"ListPackageDecisions shows {listed!r}"


def _listed(ctx, continuum, ids: set[str]) -> dict[str, dict]:
    """The listing's entries for ``ids`` once all of them appear on its first page."""
    deadline = time.monotonic() + _budget_s(ctx, _LISTING_S)
    while True:
        page = continuum.list_package_decisions(maxResults=100)["decisions"]
        found = {d["decisionId"]: d for d in page if d["decisionId"] in ids}
        if set(found) == ids:
            return found
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError("the run budget ended before the decisions were listed")
            raise AssertionError(f"ListPackageDecisions never listed {sorted(ids - set(found))}")
        time.sleep(2.0)


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
