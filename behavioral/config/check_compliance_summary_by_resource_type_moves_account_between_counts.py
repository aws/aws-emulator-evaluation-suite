"""compliance-summary-by-resource-type-moves-account-between-counts."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compliance-summary-by-resource-type-moves-account-between-counts"
GROUP = "compliance"
SERVICES = ["config"]

_KEEP = ("name", "roleARN", "recordingGroup", "recordingMode")
_ACCOUNT_TYPE = "AWS::::Account"
_RESIDUE_WAIT_S = 420


def _throttled(fn, attempts=8):
    """Run ``fn``, backing off on Config's control-plane throttle only."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _gone(undo, *missing):
    """A cleanup running ``undo``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _until(read, ready, what, budget_s):
    """Re-read every 2 s until ``ready(value)``; raise with the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _set_aside_customer_recorders(ctx, cfg):
    """Config keeps one customer-managed recorder per Region: remove any present, restore it after."""
    states = {
        s["name"]: s.get("recording", False)
        for s in _throttled(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
    }
    for rec in _throttled(cfg.describe_configuration_recorders)["ConfigurationRecorders"]:
        if rec.get("servicePrincipal"):
            continue
        body = {k: rec[k] for k in _KEEP if k in rec}
        was_on = states.get(rec["name"], False)

        def _put_back(body=body, was_on=was_on):
            _throttled(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            if was_on:
                _throttled(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=body["name"]))

        if was_on:
            _throttled(lambda n=rec["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
        _throttled(lambda n=rec["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))
        ctx.on_cleanup(_put_back)


def _own_recorder(ctx, cfg, iam):
    """A never-started recorder of this check's own, which Config requires before any rule exists."""
    role = ctx.unique_name("sim2real-cfgsum-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "config.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetBucket*", "s3:ListAllMyBuckets"], "Resource": "*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="read-buckets", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-buckets"), "NoSuchEntity"
    ))
    name = ctx.unique_name("sim2real-cfgsum-rec-")
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                           "resourceTypes": ["AWS::S3::Bucket"]},
    }
    for attempt in range(10):
        try:
            _throttled(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            # A just-created role reads as invalid until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_gone(
        lambda: _throttled(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name)),
        "NoSuchConfigurationRecorderException",
    ))


def _process_check_pack(ctx, cfg, logical_names):
    """Deploy a conformance pack of process-check rules; return its rule names, sorted."""
    pack = ctx.unique_name("sim2real-cfgsum-pack-")
    # Conformance pack templates are YAML only.
    lines = ["Resources:"]
    for logical in logical_names:
        lines += [
            f"  {logical}:",
            "    Type: AWS::Config::ConfigRule",
            "    Properties:",
            f"      ConfigRuleName: {ctx.unique_name(f'sim2real-cfgsum-{logical.lower()}-')}",
            "      Source:",
            "        Owner: AWS",
            "        SourceIdentifier: AWS_CONFIG_PROCESS_CHECK",
        ]
    _throttled(lambda: cfg.put_conformance_pack(
        ConformancePackName=pack, TemplateBody="\n".join(lines) + "\n"
    ))
    ctx.on_cleanup(_gone(
        lambda: _throttled(lambda: cfg.delete_conformance_pack(ConformancePackName=pack)),
        "NoSuchConformancePackException",
    ))
    status = _until(
        lambda: _throttled(lambda: cfg.describe_conformance_pack_status(
            ConformancePackNames=[pack]))["ConformancePackStatusDetails"][0],
        lambda s: s["ConformancePackState"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
        "the conformance pack deploy", 240,
    )
    assert status["ConformancePackState"] == "CREATE_COMPLETE", (
        f"conformance pack ended {status['ConformancePackState']!r}"
    )
    listed = _throttled(lambda: cfg.describe_conformance_pack_compliance(
        ConformancePackName=pack))["ConformancePackRuleComplianceList"]
    rules = sorted(r["ConfigRuleName"] for r in listed)
    assert len(rules) == len(logical_names), f"the pack holds rules {rules!r}"
    return rules


def _evaluate(cfg, rule, account, verdict, when):
    _throttled(lambda: cfg.put_external_evaluation(
        ConfigRuleName=rule,
        ExternalEvaluation={
            "ComplianceResourceType": _ACCOUNT_TYPE,
            "ComplianceResourceId": account,
            "ComplianceType": verdict,
            "OrderingTimestamp": when,
        },
    ))


def _account_summary(cfg):
    """The AWS::::Account entry of GetComplianceSummaryByResourceType, filtered to that type."""
    rows = _throttled(lambda: cfg.get_compliance_summary_by_resource_type(
        ResourceTypes=[_ACCOUNT_TYPE]))["ComplianceSummariesByResourceType"]
    assert [r.get("ResourceType") for r in rows] == [_ACCOUNT_TYPE], (
        f"a summary filtered to {_ACCOUNT_TYPE} returned entries for {[r.get('ResourceType') for r in rows]!r}"
    )
    return rows[0]["ComplianceSummary"]


def _counts(summary):
    return (
        summary["NonCompliantResourceCount"]["CappedCount"],
        summary["NonCompliantResourceCount"]["CapExceeded"],
        summary["CompliantResourceCount"]["CappedCount"],
        summary["CompliantResourceCount"]["CapExceeded"],
    )


def _account_verdict(cfg, account):
    found = _throttled(lambda: cfg.describe_compliance_by_resource(
        ResourceType=_ACCOUNT_TYPE, ResourceId=account))["ComplianceByResources"]
    return [c["Compliance"]["ComplianceType"] for c in found if c["ResourceId"] == account]


def _rule_verdicts(cfg, account):
    """{rule name: compliance} of every rule's latest evaluation of the account resource."""
    verdicts, token = {}, None
    while True:
        extra = {"NextToken": token} if token else {}
        page = _throttled(lambda: cfg.get_compliance_details_by_resource(
            ResourceType=_ACCOUNT_TYPE, ResourceId=account, **extra))
        for r in page["EvaluationResults"]:
            rule = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"]
            verdicts[rule] = r["ComplianceType"]
        token = page.get("NextToken")
        if not token:
            return verdicts


def _await_no_outside_rule(ctx, cfg, account):
    """Wait, backing off from 2 s, until no rule evaluates the account resource: a deleted rule's
    results stay listed until its delete completes in the background."""
    budget = min(_RESIDUE_WAIT_S, (ctx.time_left() or _RESIDUE_WAIT_S) - 300)
    deadline, pause = time.monotonic() + budget, 2
    while True:
        lingering = _rule_verdicts(cfg, account)
        if not lingering:
            return
        assert time.monotonic() < deadline, (
            f"{len(lingering)} rule(s) outside this check still evaluate the account resource "
            f"after {budget:.0f}s, so its compliance cannot follow this check's rules alone"
        )
        time.sleep(pause)
        pause = min(pause * 2, 30)


def _reading(cfg, account):
    """One pass of (rule verdicts on the account resource, account summary counts)."""
    return _rule_verdicts(cfg, account), _counts(_account_summary(cfg))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """GetComplianceSummaryByResourceType counts a resource once: noncompliant while any rule fails
    it, compliant once every rule passes it, each count carrying CappedCount and CapExceeded.
    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_view-compliance.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    account = ctx.account

    _await_no_outside_rule(ctx, cfg, account)
    _set_aside_customer_recorders(ctx, cfg)
    _own_recorder(ctx, cfg, iam)
    (rule,) = _process_check_pack(ctx, cfg, ["Only"])

    others = _rule_verdicts(cfg, account)
    assert others == {}, (
        f"{len(others)} rule(s) outside this check already evaluate the account resource, "
        "so its summary cannot follow this check's rule alone"
    )

    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    _evaluate(cfg, rule, account, "NON_COMPLIANT", start)
    _, failing = _until(
        lambda: _reading(cfg, account),
        lambda r: r[0] == {rule: "NON_COMPLIANT"} and r[1] == (1, False, 0, False),
        "the account counted as one noncompliant resource", 120,
    )
    assert failing == (1, False, 0, False), f"(noncompliant, capped, compliant, capped) = {failing!r}"
    verdict = _until(lambda: _account_verdict(cfg, account), lambda v: v == ["NON_COMPLIANT"],
                     "DescribeComplianceByResource agreeing with the summary", 60)
    assert verdict == ["NON_COMPLIANT"], f"the account resource reads {verdict!r}"

    _evaluate(cfg, rule, account, "COMPLIANT", start + datetime.timedelta(seconds=30))
    _, passing = _until(
        lambda: _reading(cfg, account),
        lambda r: r[0] == {rule: "COMPLIANT"} and r[1] == (0, False, 1, False),
        "the account moving from the noncompliant to the compliant count", 120,
    )
    assert passing == (0, False, 1, False), (
        f"its only rule passes the account, yet (noncompliant, capped, compliant, capped) = {passing!r}"
    )
    verdict = _until(lambda: _account_verdict(cfg, account), lambda v: v == ["COMPLIANT"],
                     "DescribeComplianceByResource agreeing with the summary", 60)
    assert verdict == ["COMPLIANT"], f"the account resource reads {verdict!r}, the summary counts it compliant"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
