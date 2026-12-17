"""put-remediation-exceptions-on-conformance-pack-remediation-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-remediation-exceptions-on-conformance-pack-remediation-rejected"
GROUP = "remediation"
SERVICES = ["config"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_NOTE = "held for review"
_PACK_OWNED = "RemediationExceptions are not allowed to be put for service-linkedRemediationConfigurations"

# The rule's function rates the account it runs in NON_COMPLIANT and nothing else.
_RATER = '''
import datetime

import boto3


def handler(event, context):
    boto3.client("config").put_evaluations(
        Evaluations=[{
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": event["accountId"],
            "ComplianceType": "NON_COMPLIANT",
            "OrderingTimestamp": datetime.datetime.now(datetime.timezone.utc),
        }],
        ResultToken=event["resultToken"],
    )
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _wait_for(read, done, *, timeout_s, what):
    """Read first, then every 2 s until ``done`` holds; raise with the last value at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _service_role(ctx, iam, principal, statements):
    """A role ``principal`` assumes, holding only the inline statements given."""
    name = ctx.unique_name("sim2real-exc-pack-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="only",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="only"), "NoSuchEntity"
    ))
    return arn


def _stopped_recorder(ctx, cfg, role_arn):
    """Config rules need a customer managed recorder and a Region holds one: set any present aside
    first, restore it afterwards, and create a never-started recorder of the check's own."""
    present = [
        r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    recording = {
        s["name"]
        for s in cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
        if s.get("recording")
    }
    fields = ("name", "roleARN", "recordingGroup", "recordingMode")

    def restore():
        for prior in present:
            cfg.put_configuration_recorder(
                ConfigurationRecorder={k: v for k, v in prior.items() if k in fields}
            )
            if prior["name"] in recording:
                cfg.start_configuration_recorder(ConfigurationRecorderName=prior["name"])

    ctx.on_cleanup(restore)
    for prior in present:
        if prior["name"] in recording:
            cfg.stop_configuration_recorder(ConfigurationRecorderName=prior["name"])
        cfg.delete_configuration_recorder(ConfigurationRecorderName=prior["name"])

    name = ctx.unique_name("sim2real-exc-pack-")
    recorder = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::SSM::Parameter"]},
    }
    for attempt in range(8):
        try:
            cfg.put_configuration_recorder(ConfigurationRecorder=recorder)
            break
        except ClientError as exc:
            # Config validates a just-created role a little after IAM returns it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException",
    ))


def _reap_log_group(logs, name, *, reads=3, budget_s=120.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s:.0f}s of deletes")
            time.sleep(2)


def _rater_function(ctx, lam, logs, role_arn):
    """A function Config may invoke that rates the account NON_COMPLIANT; returns its ARN."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("rater.py", _RATER)
    name = ctx.unique_name("sim2real-exc-pack-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="rater.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet with this code.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=name, StatementId="config-invoke", Action="lambda:InvokeFunction",
        Principal="config.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _account_verdict(cfg, rule, account):
    results = cfg.get_compliance_details_by_config_rule(ConfigRuleName=rule)["EvaluationResults"]
    for r in results:
        q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
        if q["ResourceType"] == "AWS::::Account" and q["ResourceId"] == account:
            return r["ComplianceType"]
    return None


def _pack_rule(ctx, cfg, runbook, runbook_role):
    """Deploy a conformance pack of one process check with a manual remediation; return the rule."""
    pack = ctx.unique_name("sim2real-exc-pack-")
    # Conformance pack templates are YAML.
    template = f"""Resources:
  Attestation:
    Type: AWS::Config::ConfigRule
    Properties:
      ConfigRuleName: "{pack}-attest"
      Source:
        Owner: AWS
        SourceIdentifier: AWS_CONFIG_PROCESS_CHECK
  Remedy:
    Type: AWS::Config::RemediationConfiguration
    DependsOn: Attestation
    Properties:
      ConfigRuleName: "{pack}-attest"
      TargetType: SSM_DOCUMENT
      TargetId: "{runbook}"
      Automatic: false
      Parameters:
        AutomationAssumeRole:
          StaticValue:
            Values: ["{runbook_role}"]
        Target:
          ResourceValue:
            Value: RESOURCE_ID
"""
    cfg.put_conformance_pack(ConformancePackName=pack, TemplateBody=template)

    def status():
        try:
            return cfg.describe_conformance_pack_status(ConformancePackNames=[pack])[
                "ConformancePackStatusDetails"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
                return []
            raise

    def remove():
        try:
            cfg.delete_conformance_pack(ConformancePackName=pack)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
                return
            raise
        _wait_for(status, lambda s: s == [], timeout_s=600.0, what="the conformance pack's removal")

    ctx.on_cleanup(remove)
    _wait_for(status, lambda s: bool(s) and s[0]["ConformancePackState"] == "CREATE_COMPLETE",
              timeout_s=_budget_s(ctx, 300.0), what="the conformance pack reaching CREATE_COMPLETE")
    rules = cfg.describe_conformance_pack_compliance(ConformancePackName=pack)[
        "ConformancePackRuleComplianceList"]
    assert len(rules) == 1, f"the pack should deploy one rule, it lists {len(rules)}"
    return rules[0]["ConfigRuleName"]


def _exceptions(cfg, rule):
    found, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = cfg.describe_remediation_exceptions(ConfigRuleName=rule, **extra)
        found += page["RemediationExceptions"]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A remediation a conformance pack deploys takes no remediation exception, even for its rule's
    NON_COMPLIANT key, and lists none; a rule and remediation the caller puts directly accept the
    same key and list its exception."""
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    account = ctx.account

    recorder_role = _service_role(ctx, iam, "config.amazonaws.com", [
        {"Effect": "Allow", "Action": "config:Describe*", "Resource": "*"},
    ])
    rater_role = _service_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"},
    ])
    runbook_role = _service_role(ctx, iam, "ssm.amazonaws.com", [
        {"Effect": "Allow", "Action": "ssm:GetAutomationExecution", "Resource": "*"},
    ])

    _stopped_recorder(ctx, cfg, recorder_role)

    runbook = ctx.unique_name("sim2real-exc-pack-")
    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON", Tags=[_TAG],
        Content=json.dumps({
            "schemaVersion": "0.3",
            "assumeRole": "{{ AutomationAssumeRole }}",
            "parameters": {"AutomationAssumeRole": {"type": "String"},
                           "Target": {"type": "String"}},
            "mainSteps": [{"name": "Hold", "action": "aws:sleep",
                           "inputs": {"Duration": "PT1S"}}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    # The twin: a rule and remediation configuration the caller owns directly.
    rater_arn = _rater_function(ctx, lam, logs, rater_role)
    direct = ctx.unique_name("sim2real-exc-pack-")
    cfg.put_config_rule(
        ConfigRule={
            "ConfigRuleName": direct,
            "Source": {
                "Owner": "CUSTOM_LAMBDA",
                "SourceIdentifier": rater_arn,
                "SourceDetails": [{
                    "EventSource": "aws.config",
                    "MessageType": "ScheduledNotification",
                    "MaximumExecutionFrequency": "TwentyFour_Hours",
                }],
            },
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(_teardown(lambda: cfg.delete_config_rule(ConfigRuleName=direct),
                             "NoSuchConfigRuleException"))
    put = cfg.put_remediation_configurations(RemediationConfigurations=[{
        "ConfigRuleName": direct,
        "TargetType": "SSM_DOCUMENT",
        "TargetId": runbook,
        "Automatic": False,
        "Parameters": {
            "AutomationAssumeRole": {"StaticValue": {"Values": [runbook_role]}},
            "Target": {"ResourceValue": {"Value": "RESOURCE_ID"}},
        },
    }])
    ctx.on_cleanup(_teardown(lambda: cfg.delete_remediation_configuration(ConfigRuleName=direct),
                             "NoSuchRemediationConfigurationException"))
    assert put["FailedBatches"] == [], f"the direct remediation configuration was refused: {put!r}"

    packed = _pack_rule(ctx, cfg, runbook, runbook_role)
    cfg.put_external_evaluation(
        ConfigRuleName=packed,
        ExternalEvaluation={
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": account,
            "ComplianceType": "NON_COMPLIANT",
            "OrderingTimestamp": datetime.now(timezone.utc),
        },
    )
    for rule, what in ((packed, "the pack's rule"), (direct, "the direct rule")):
        _wait_for(lambda r=rule: _account_verdict(cfg, r, account), lambda v: v == "NON_COMPLIANT",
                  timeout_s=_budget_s(ctx, 240.0), what=f"{what} rating the account NON_COMPLIANT")

    key = {"ResourceType": "AWS::::Account", "ResourceId": account}
    for rule in (packed, direct):
        ctx.on_cleanup(_teardown(
            lambda r=rule: cfg.delete_remediation_exceptions(ConfigRuleName=r, ResourceKeys=[key]),
            "NoSuchRemediationExceptionException",
        ))

    got = _refusal(lambda: cfg.put_remediation_exceptions(
        ConfigRuleName=packed, ResourceKeys=[key], Message=_NOTE
    ))
    want = ("InsufficientPermissionsException", _PACK_OWNED)
    assert got == want, f"the pack's remediation answered {got!r}, expected {want!r}"
    held = _exceptions(cfg, packed)
    assert held == [], f"the pack's rule should list no exception, it lists {len(held)}"

    accepted = cfg.put_remediation_exceptions(
        ConfigRuleName=direct, ResourceKeys=[key], Message=_NOTE
    )
    assert accepted["FailedBatches"] == [], f"the direct rule refused the key: {accepted!r}"
    listed = _wait_for(lambda: _exceptions(cfg, direct), bool, timeout_s=_budget_s(ctx, 60.0),
                       what="the direct rule's exception")
    shape = [(e["ResourceType"], e["ResourceId"] == account, e.get("Message")) for e in listed]
    assert shape == [("AWS::::Account", True, _NOTE)], (
        f"the direct rule should list one exception for the account, got {shape!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
