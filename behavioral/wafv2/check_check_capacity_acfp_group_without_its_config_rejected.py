"""check-capacity-acfp-group-without-its-config-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "check-capacity-acfp-group-without-its-config-rejected"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_GROUP = "AWSManagedRulesACFPRuleSet"


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _acfp_rule(configs: list | None) -> dict:
    statement = {"VendorName": "AWS", "Name": _GROUP}
    if configs is not None:
        statement["ManagedRuleGroupConfigs"] = configs
    return {
        "Name": "signup-guard", "Priority": 0, "OverrideAction": {"None": {}},
        "Statement": {"ManagedRuleGroupStatement": statement},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "signupguard"},
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The ACFP managed group needs its AWSManagedRulesACFPRuleSet configuration: CheckCapacity
    prices the group with its creation and registration paths and refuses it without them.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-acfp-rg-using.html
    """
    waf = ctx.client("wafv2")
    config = {"AWSManagedRulesACFPRuleSet": {
        "CreationPath": "/accounts/new",
        "RegistrationPagePath": "/accounts/form",
        "RequestInspection": {
            "PayloadType": "FORM_ENCODED",
            "UsernameField": {"Identifier": "login"},
            "EmailField": {"Identifier": "mail"},
        },
    }}
    priced = waf.check_capacity(Scope="REGIONAL", Rules=[_acfp_rule([config])])["Capacity"]
    reported = waf.describe_managed_rule_group(
        VendorName="AWS", Name=_GROUP, Scope="REGIONAL")["Capacity"]
    assert priced == reported, (
        f"the configured group costs {priced!r} WCU, the group reports {reported!r}"
    )

    got = _refused(lambda: waf.check_capacity(Scope="REGIONAL", Rules=[_acfp_rule(None)]))
    assert got == (
        "WAFInvalidParameterException",
        "Error reason: REQUIRED_FIELD_MISSING, field: MANAGED_RULE_GROUP_CONFIG, "
        "parameter: ManagedRuleGroupStatement",
    ), (
        f"the group without its configuration gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
