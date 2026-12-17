"""compliance-by-resource-id-without-resource-type-rejected."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compliance-by-resource-id-without-resource-type-rejected"
GROUP = "compliance"
SERVICES = ["config"]

_KEEP = ("name", "roleARN", "recordingGroup", "recordingMode")
_ACCOUNT_TYPE = "AWS::::Account"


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
    role = ctx.unique_name("sim2real-cfgrid-role-")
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
    name = ctx.unique_name("sim2real-cfgrid-rec-")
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
    pack = ctx.unique_name("sim2real-cfgrid-pack-")
    # Conformance pack templates are YAML only.
    lines = ["Resources:"]
    for logical in logical_names:
        lines += [
            f"  {logical}:",
            "    Type: AWS::Config::ConfigRule",
            "    Properties:",
            f"      ConfigRuleName: {ctx.unique_name(f'sim2real-cfgrid-{logical.lower()}-')}",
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _verdicts(page, account):
    return [c["Compliance"]["ComplianceType"] for c in page["ComplianceByResources"]
            if c["ResourceId"] == account]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DescribeComplianceByResource refuses a ResourceId sent without its ResourceType, while the
    same id with its type, and the type alone, both report the evaluated resource.
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    account = ctx.account

    _set_aside_customer_recorders(ctx, cfg)
    _own_recorder(ctx, cfg, iam)
    (rule,) = _process_check_pack(ctx, cfg, ["Only"])
    _evaluate(cfg, rule, account, "NON_COMPLIANT",
              datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0))

    paired = _until(
        lambda: _verdicts(_throttled(lambda: cfg.describe_compliance_by_resource(
            ResourceType=_ACCOUNT_TYPE, ResourceId=account)), account),
        lambda v: v == ["NON_COMPLIANT"], "the evaluation reaching the account resource", 120,
    )
    assert paired == ["NON_COMPLIANT"], f"type and id together read {paired!r}"

    got = _refusal(lambda: cfg.describe_compliance_by_resource(ResourceId=account))
    assert got == (
        "InvalidParameterValueException",
        "ResourceType should not be null when resourceId is provided.",
    ), (
        f"a ResourceId without its ResourceType: got {got!r}"
    )

    by_type, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = _throttled(lambda: cfg.describe_compliance_by_resource(
            ResourceType=_ACCOUNT_TYPE, **extra))
        by_type += _verdicts(page, account)
        token = page.get("NextToken")
        if not token:
            break
    assert by_type == ["NON_COMPLIANT"], f"the type alone lists the account resource as {by_type!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
