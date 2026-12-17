"""describe-compliance-by-config-rule-compliance-types-filter-returns-only-matching-rules."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-compliance-by-config-rule-compliance-types-filter-returns-only-matching-rules"
GROUP = "compliance"
SERVICES = ["config"]

_TAG = {"Key": "sim2real", "Value": CHECK}

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "config.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

# The recorder is created but never started, so its role only needs to be assumable.
_ROLE_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "config:DescribeConfigurationRecorders", "Resource": "*"}
        ],
    }
)


def _teardown(undo, *gone_codes):
    """A cleanup that runs ``undo`` and raises on any error but the resource's own not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _wait_for(read, done, what, budget_s=300.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _free_recorder_slot(ctx, cfg):
    """Free the Region's single recorder slot: move aside an unstarted recorder, restored at the end."""
    held = [
        r
        for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    if not held:
        return
    status = cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    assert not any(s.get("recording") for s in status), (
        "a configuration recorder in this Region is recording; the check leaves it untouched"
    )
    assert not cfg.describe_delivery_channels()["DeliveryChannels"], (
        "a delivery channel exists in this Region; the check leaves it and its recorder untouched"
    )
    kept = ("name", "roleARN", "recordingGroup", "recordingMode")
    for rec in held:
        body = {k: v for k, v in rec.items() if k in kept}
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])
        ctx.on_cleanup(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))


def _own_recorder(ctx, cfg, iam):
    """Create an unstarted recorder (one per Region) and its role; PutConformancePack needs one."""
    _free_recorder_slot(ctx, cfg)
    role = ctx.unique_name("sim2real-cfg-filter-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="describe-only", PolicyDocument=_ROLE_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-only"), "NoSuchEntity"
        )
    )
    name = ctx.unique_name("sim2real-cfg-filter-rec-")
    body = {
        "name": name,
        "roleARN": arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::S3::Bucket"]},
    }
    for attempt in range(10):
        try:
            cfg.put_configuration_recorder(ConfigurationRecorder=body)
            break
        except ClientError as exc:
            # A just-created role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
            "NoSuchConfigurationRecorderException",
        )
    )


def _pack_state(cfg, pack):
    try:
        found = cfg.describe_conformance_pack_status(ConformancePackNames=[pack])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
            return "GONE"
        raise
    statuses = found["ConformancePackStatusDetails"]
    return statuses[0]["ConformancePackState"] if statuses else "GONE"


def _delete_pack(cfg, pack):
    cfg.delete_conformance_pack(ConformancePackName=pack)
    _wait_for(
        lambda: _pack_state(cfg, pack), lambda s: s == "GONE", f"pack {pack} deleted", budget_s=600.0
    )


def _process_check_pack(ctx, cfg, labels):
    """Deploy a pack of process-check rules, one per label; return {label: deployed rule name}."""
    pack = ctx.unique_name("sim2real-cfg-filter-pack-")
    resources = "".join(
        f"  Rule{label.capitalize()}:\n"
        "    Type: AWS::Config::ConfigRule\n"
        "    Properties:\n"
        f"      ConfigRuleName: sim2real-{label}\n"
        "      Source:\n"
        "        Owner: AWS\n"
        "        SourceIdentifier: AWS_CONFIG_PROCESS_CHECK\n"
        for label in labels
    )
    cfg.put_conformance_pack(ConformancePackName=pack, TemplateBody="Resources:\n" + resources)
    ctx.on_cleanup(_teardown(lambda: _delete_pack(cfg, pack), "NoSuchConformancePackException"))
    state = _wait_for(
        lambda: _pack_state(cfg, pack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED"),
        f"pack {pack} reaches a terminal state",
        budget_s=600.0,
    )
    assert state == "CREATE_COMPLETE", f"pack {pack} ended in {state!r}, expected CREATE_COMPLETE"
    rules = cfg.describe_conformance_pack_compliance(ConformancePackName=pack)[
        "ConformancePackRuleComplianceList"
    ]
    deployed = [r["ConfigRuleName"] for r in rules]
    names = {}
    for label in labels:
        matches = [n for n in deployed if n.startswith(f"sim2real-{label}")]
        assert len(matches) == 1, f"pack rules {deployed!r} hold {len(matches)} for label {label!r}"
        names[label] = matches[0]
    return names


def _verdict(cfg, account, rule, compliance, at):
    cfg.put_external_evaluation(
        ConfigRuleName=rule,
        ExternalEvaluation={
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": account,
            "ComplianceType": compliance,
            "OrderingTimestamp": at,
        },
    )


def _by_rule(cfg, names, types=None):
    kwargs = {"ConfigRuleNames": list(names)}
    if types is not None:
        kwargs["ComplianceTypes"] = list(types)
    out = {}
    for page in cfg.get_paginator("describe_compliance_by_config_rule").paginate(**kwargs):
        for entry in page["ComplianceByConfigRules"]:
            out[entry["ConfigRuleName"]] = entry["Compliance"]
    return out


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """DescribeComplianceByConfigRule's ComplianceTypes filter returns only the named rules whose
    current compliance matches, and follows a rule whose verdict changes.
    """
    cfg = ctx.client("config")
    _own_recorder(ctx, cfg, ctx.client("iam"))
    rules = _process_check_pack(ctx, cfg, ("pass", "fail"))
    passing, failing = rules["pass"], rules["fail"]
    both = (passing, failing)

    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    _verdict(cfg, ctx.account, passing, "COMPLIANT", start)
    _verdict(cfg, ctx.account, failing, "NON_COMPLIANT", start)

    unfiltered = _wait_for(
        lambda: _by_rule(cfg, both),
        lambda got: {n: c.get("ComplianceType") for n, c in got.items()}
        == {passing: "COMPLIANT", failing: "NON_COMPLIANT"},
        "both rules report their submitted verdicts",
    )

    only_bad = _by_rule(cfg, both, ["NON_COMPLIANT"])
    assert set(only_bad) == {failing}, (
        f"NON_COMPLIANT filter returned rules {sorted(only_bad)!r}, expected only the failing rule"
    )
    count = only_bad[failing].get("ComplianceContributorCount")
    assert count == {"CappedCount": 1, "CapExceeded": False}, (
        f"the failing rule's contributor count was {count!r}, expected one non-compliant resource"
    )

    only_good = _by_rule(cfg, both, ["COMPLIANT"])
    assert set(only_good) == {passing}, (
        f"COMPLIANT filter returned rules {sorted(only_good)!r}, expected only the passing rule"
    )
    assert only_good[passing] == unfiltered[passing], (
        f"filtered entry {only_good[passing]!r} differs from unfiltered {unfiltered[passing]!r}"
    )

    either = _by_rule(cfg, both, ["COMPLIANT", "NON_COMPLIANT"])
    assert set(either) == set(both), f"two-type filter returned {sorted(either)!r}, expected both"

    # A newer verdict turns the passing rule non-compliant; the filter follows the current state.
    _verdict(cfg, ctx.account, passing, "NON_COMPLIANT", datetime.now(timezone.utc))
    _wait_for(
        lambda: _by_rule(cfg, both).get(passing, {}).get("ComplianceType"),
        lambda t: t == "NON_COMPLIANT",
        "the passing rule turns NON_COMPLIANT after a newer verdict",
    )
    now_bad = _by_rule(cfg, both, ["NON_COMPLIANT"])
    assert set(now_bad) == set(both), (
        f"NON_COMPLIANT filter returned {sorted(now_bad)!r} after the change, expected both rules"
    )
    now_good = _by_rule(cfg, both, ["COMPLIANT"])
    assert now_good == {}, f"COMPLIANT filter returned {sorted(now_good)!r}, expected no rules"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
