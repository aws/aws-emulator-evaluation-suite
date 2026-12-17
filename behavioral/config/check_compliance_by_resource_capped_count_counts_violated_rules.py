"""compliance-by-resource-capped-count-counts-violated-rules."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compliance-by-resource-capped-count-counts-violated-rules"
GROUP = "compliance"
SERVICES = ["config"]

_PROCESS_CHECK = "AWS_CONFIG_PROCESS_CHECK"


def _call(fn, **kwargs):
    """One Config request, backing off a bounded number of times when the caller is throttled."""
    for attempt in range(6):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 5:
                raise
            time.sleep(1.5 * 2**attempt)
    raise AssertionError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup that runs undo() and raises on anything but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s=150.0):
    """Re-read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _hold_recorder(ctx, cfg, iam):
    """Give the Region's one customer-managed recorder to this check (never started).

    A recorder already there is set aside first and put back, recording as before, at the end.
    """
    prior = [
        r
        for r in _call(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    statuses = _call(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
    was_recording = {s["name"] for s in statuses if s.get("recording")}

    def _put_back():
        for rec in prior:
            body = {k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec}
            _call(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            if rec["name"] in was_recording:
                _call(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"]))

    ctx.on_cleanup(_put_back)
    for rec in prior:
        if rec["name"] in was_recording:
            _call(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"]))
        _call(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"]))

    role = ctx.unique_name("sim2real-cfgrec-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole must return the ARN of the role it created in this account; got one of length {len(role_arn)}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "config:Describe*", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="describe", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe"), "NoSuchEntity")
    )

    name = ctx.unique_name("sim2real-cfgrec-")
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::S3::Bucket"]},
    }
    for attempt in range(10):
        try:
            _call(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            # A role IAM has only just created is refused until it propagates.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(
        _teardown(
            lambda: _call(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name)),
            "NoSuchConfigurationRecorderException",
        )
    )
    return name


def _pack_rules(ctx, cfg, *stems):
    """Deploy one conformance pack of process-check rules; return each stem's full rule name.

    Config creates AWS_CONFIG_PROCESS_CHECK rules only from a conformance pack, and suffixes
    each name it is given.
    """
    pack = ctx.unique_name("sim2real-cfgpack-")
    names = {stem: ctx.unique_name(f"sim2real-{stem}-") for stem in stems}
    body = "Resources:\n" + "".join(
        f"  Rule{i}:\n"
        "    Type: AWS::Config::ConfigRule\n"
        "    Properties:\n"
        f"      ConfigRuleName: {name}\n"
        "      Source:\n"
        "        Owner: AWS\n"
        f"        SourceIdentifier: {_PROCESS_CHECK}\n"
        for i, name in enumerate(names.values())
    )
    _call(cfg.put_conformance_pack, ConformancePackName=pack, TemplateBody=body)
    ctx.on_cleanup(lambda p=pack: _drop_pack(cfg, p))

    def state():
        rows = _call(cfg.describe_conformance_pack_status, ConformancePackNames=[pack])
        return rows["ConformancePackStatusDetails"][0]["ConformancePackState"]

    final = _until(state, lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED"), "the pack deploying", 300.0)
    assert final == "CREATE_COMPLETE", f"conformance pack ended {final!r}, expected CREATE_COMPLETE"

    def resolve():
        found = {}
        for page in cfg.get_paginator("describe_config_rules").paginate():
            for rule in page["ConfigRules"]:
                for stem, name in names.items():
                    if rule["ConfigRuleName"].startswith(name) and rule.get("ConfigRuleState") == "ACTIVE":
                        found[stem] = rule["ConfigRuleName"]
        return found

    found = _until(resolve, lambda f: len(f) == len(names), "every pack rule listed ACTIVE", 120.0)
    return found


def _drop_pack(cfg, pack):
    """Delete a conformance pack and wait until Config no longer knows it."""
    for attempt in range(8):
        try:
            _call(cfg.delete_conformance_pack, ConformancePackName=pack)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConformancePackException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    deadline = time.monotonic() + 300.0
    while True:
        try:
            _call(cfg.describe_conformance_packs, ConformancePackNames=[pack])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"conformance pack {pack!r} still listed 300s after its delete")
        time.sleep(2.0)


def _verdict(cfg, rule, account, compliance):
    """Record one external evaluation of this account against a process-check rule."""
    _call(
        cfg.put_external_evaluation,
        ConfigRuleName=rule,
        ExternalEvaluation={
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": account,
            "ComplianceType": compliance,
            "Annotation": f"sim2real {compliance.lower()}",
            "OrderingTimestamp": datetime.now(timezone.utc),
        },
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DescribeComplianceByResource counts, in CappedCount, the rules a resource violates: two
    rules judging the account NON_COMPLIANT read 2, and a later COMPLIANT verdict from one
    lowers it to 1, always matching the resource's NON_COMPLIANT evaluation results.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_view-compliance.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    _hold_recorder(ctx, cfg, iam)
    rules = _pack_rules(ctx, cfg, "pca", "pcb")
    first, second = rules["pca"], rules["pcb"]

    def by_resource():
        rows = _call(
            cfg.describe_compliance_by_resource,
            ResourceType="AWS::::Account",
            ResourceId=ctx.account,
        )["ComplianceByResources"]
        assert len(rows) == 1, f"one resource was asked for, {len(rows)} rows came back"
        assert rows[0]["ResourceType"] == "AWS::::Account" and rows[0]["ResourceId"] == ctx.account, (
            f"the row must be this account's AWS::::Account resource; got type {rows[0]['ResourceType']!r}"
        )
        return rows[0]["Compliance"]

    def violated_rules():
        names = set()
        token = None
        while True:
            kwargs = {"ResourceType": "AWS::::Account", "ResourceId": ctx.account, "ComplianceTypes": ["NON_COMPLIANT"]}
            if token:
                kwargs["NextToken"] = token
            page = _call(cfg.get_compliance_details_by_resource, **kwargs)
            for result in page["EvaluationResults"]:
                names.add(result["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"])
            token = page.get("NextToken")
            if not token:
                return names

    def both():
        return by_resource(), violated_rules()

    def agrees(view, must_hold, must_not_hold):
        compliance, names = view
        count = compliance.get("ComplianceContributorCount", {}).get("CappedCount")
        return must_hold <= names and not (must_not_hold & names) and count == len(names)

    _verdict(cfg, first, ctx.account, "NON_COMPLIANT")
    _verdict(cfg, second, ctx.account, "NON_COMPLIANT")
    compliance, names = _until(both, lambda v: agrees(v, {first, second}, set()), "both rules counted")
    assert compliance["ComplianceType"] == "NON_COMPLIANT", f"expected NON_COMPLIANT, got {compliance!r}"
    assert compliance["ComplianceContributorCount"] == {"CappedCount": len(names), "CapExceeded": False}, (
        f"expected CappedCount {len(names)} (the violated rules) with CapExceeded false; got {compliance!r}"
    )
    own = len(names & {first, second})
    assert own == 2, f"both of the check's rules are violated, so they contribute 2 to the count; got {own}"
    count_before = compliance["ComplianceContributorCount"]["CappedCount"]

    _verdict(cfg, first, ctx.account, "COMPLIANT")
    compliance, after = _until(both, lambda v: agrees(v, {second}, {first}), "the COMPLIANT rule dropping out")
    assert compliance["ComplianceType"] == "NON_COMPLIANT", (
        f"one violated rule keeps the resource NON_COMPLIANT; got {compliance!r}"
    )
    assert compliance["ComplianceContributorCount"] == {"CappedCount": len(after), "CapExceeded": False}, (
        f"expected CappedCount {len(after)} after one rule turned COMPLIANT; got {compliance!r}"
    )
    own = len(after & {first, second})
    assert own == 1, f"one of the check's rules is still violated, so they contribute 1 to the count; got {own}"
    dropped = count_before - compliance["ComplianceContributorCount"]["CappedCount"]
    assert dropped == 1 and names - after == {first}, (
        f"the COMPLIANT verdict removes exactly that one rule from the count; the count fell by {dropped}"
    )

    details = _call(
        cfg.get_compliance_details_by_resource,
        ResourceType="AWS::::Account",
        ResourceId=ctx.account,
        ComplianceTypes=["COMPLIANT"],
    )["EvaluationResults"]
    passing = {r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"] for r in details}
    assert first in passing and second not in passing, (
        f"only the rule given a COMPLIANT verdict must list as COMPLIANT; first listed: {first in passing}, "
        f"second listed: {second in passing}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
