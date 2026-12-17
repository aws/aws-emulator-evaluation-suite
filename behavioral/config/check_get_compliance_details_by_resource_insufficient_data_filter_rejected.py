"""get-compliance-details-by-resource-insufficient-data-filter-rejected."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-compliance-details-by-resource-insufficient-data-filter-rejected"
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
    role = ctx.unique_name("sim2real-cfg-detail-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="describe-only", PolicyDocument=_ROLE_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-only"), "NoSuchEntity"
        )
    )
    name = ctx.unique_name("sim2real-cfg-detail-rec-")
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
    pack = ctx.unique_name("sim2real-cfg-detail-pack-")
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


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _details(cfg, account, types=None):
    """{rule name: compliance type} of every evaluation result for the account resource."""
    kwargs = {"ResourceType": "AWS::::Account", "ResourceId": account}
    if types is not None:
        kwargs["ComplianceTypes"] = list(types)
    out = {}
    for page in cfg.get_paginator("get_compliance_details_by_resource").paginate(**kwargs):
        for result in page["EvaluationResults"]:
            qualifier = result["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            out[qualifier["ConfigRuleName"]] = result["ComplianceType"]
    return out


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """GetComplianceDetailsByResource filters a resource's results by COMPLIANT or NON_COMPLIANT,
    but refuses INSUFFICIENT_DATA as a filter value, which it only ever reports.
    """
    cfg = ctx.client("config")
    _own_recorder(ctx, cfg, ctx.client("iam"))
    rules = _process_check_pack(ctx, cfg, ("pass", "fail"))
    passing, failing = rules["pass"], rules["fail"]
    ours = {passing, failing}

    at = datetime.now(timezone.utc) - timedelta(minutes=5)
    _verdict(cfg, ctx.account, passing, "COMPLIANT", at)
    _verdict(cfg, ctx.account, failing, "NON_COMPLIANT", at)
    _wait_for(
        lambda: {n: t for n, t in _details(cfg, ctx.account).items() if n in ours},
        lambda got: got == {passing: "COMPLIANT", failing: "NON_COMPLIANT"},
        "the account resource carries both submitted verdicts",
    )

    # The legal neighbours: each documented filter value narrows the results to its own type.
    bad = _details(cfg, ctx.account, ["NON_COMPLIANT"])
    assert set(bad.values()) == {"NON_COMPLIANT"}, f"NON_COMPLIANT filter returned {bad!r}"
    assert ours & set(bad) == {failing}, (
        f"NON_COMPLIANT filter kept {sorted(ours & set(bad))!r} of the two rules, expected the failing one"
    )
    good = _details(cfg, ctx.account, ["COMPLIANT"])
    assert set(good.values()) == {"COMPLIANT"}, f"COMPLIANT filter returned {good!r}"
    assert ours & set(good) == {passing}, (
        f"COMPLIANT filter kept {sorted(ours & set(good))!r} of the two rules, expected the passing one"
    )

    got = _error(
        lambda: cfg.get_compliance_details_by_resource(
            ResourceType="AWS::::Account",
            ResourceId=ctx.account,
            ComplianceTypes=["INSUFFICIENT_DATA"],
        )
    )
    assert got == (
        "InvalidParameterValueException",
        "The provided compliance type is not allowed. The valid values allowed are: "
        "[NOT_APPLICABLE, COMPLIANT, NON_COMPLIANT]. Provide a valid compliance type.",
    ), f"an INSUFFICIENT_DATA filter was answered {got!r}"

    # The refusal leaves the results as they were: the same unfiltered read still holds both.
    after = {n: t for n, t in _details(cfg, ctx.account).items() if n in ours}
    assert after == {passing: "COMPLIANT", failing: "NON_COMPLIANT"}, (
        f"after the refused filter the two rules read {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
