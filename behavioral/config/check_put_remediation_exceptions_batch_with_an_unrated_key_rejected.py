"""put-remediation-exceptions-batch-with-an-unrated-key-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-remediation-exceptions-batch-with-an-unrated-key-rejected"
GROUP = "remediation"
SERVICES = ["config"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_NOTE = "held for review"
_PEER_NOTE = "peer held for review"

# The rule's function rates the account it runs in and the one parameter key it is given
# NON_COMPLIANT, and nothing else.
_RATER = '''
import datetime
import os

import boto3


def handler(event, context):
    now = datetime.datetime.now(datetime.timezone.utc)
    keys = [("AWS::::Account", event["accountId"]), ("AWS::SSM::Parameter", os.environ["PEER_ID"])]
    boto3.client("config").put_evaluations(
        Evaluations=[{
            "ComplianceResourceType": kind,
            "ComplianceResourceId": rid,
            "ComplianceType": "NON_COMPLIANT",
            "OrderingTimestamp": now,
        } for kind, rid in keys],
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
    name = ctx.unique_name("sim2real-exc-unrated-")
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

    name = ctx.unique_name("sim2real-exc-unrated-")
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


def _rater_function(ctx, lam, logs, role_arn, peer_id):
    """A function Config may invoke that rates the account and the parameter key ``peer_id``
    NON_COMPLIANT; returns its ARN."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("rater.py", _RATER)
    name = ctx.unique_name("sim2real-exc-unrated-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="rater.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
                Environment={"Variables": {"PEER_ID": peer_id}},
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


def _verdicts(cfg, rule):
    """Each rated key of the rule, as (type, id), mapped to its compliance type."""
    results = cfg.get_compliance_details_by_config_rule(ConfigRuleName=rule)["EvaluationResults"]
    found = {}
    for r in results:
        q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
        found[(q["ResourceType"], q["ResourceId"])] = r["ComplianceType"]
    return found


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
    """PutRemediationExceptions is all or nothing: a batch pairing a NON_COMPLIANT key with an unrated
    key is refused whole, naming the unrated key, and its rated key stays unlisted once a later
    exception on a second rated key lists; the rated key alone is then accepted and listed."""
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
    peer = {"ResourceType": "AWS::SSM::Parameter",
            "ResourceId": ctx.unique_name("sim2real-exc-peer-")}
    rater_arn = _rater_function(ctx, lam, logs, rater_role, peer["ResourceId"])

    rule = ctx.unique_name("sim2real-exc-unrated-")
    cfg.put_config_rule(
        ConfigRule={
            "ConfigRuleName": rule,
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
    ctx.on_cleanup(_teardown(lambda: cfg.delete_config_rule(ConfigRuleName=rule),
                             "NoSuchConfigRuleException"))

    runbook = ctx.unique_name("sim2real-exc-unrated-")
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

    put = cfg.put_remediation_configurations(RemediationConfigurations=[{
        "ConfigRuleName": rule,
        "TargetType": "SSM_DOCUMENT",
        "TargetId": runbook,
        "Automatic": False,
        "Parameters": {
            "AutomationAssumeRole": {"StaticValue": {"Values": [runbook_role]}},
            "Target": {"ResourceValue": {"Value": "RESOURCE_ID"}},
        },
    }])
    ctx.on_cleanup(_teardown(lambda: cfg.delete_remediation_configuration(ConfigRuleName=rule),
                             "NoSuchRemediationConfigurationException"))
    assert put["FailedBatches"] == [], f"the remediation configuration was refused: {put!r}"

    rated = {"ResourceType": "AWS::::Account", "ResourceId": account}
    both = {(k["ResourceType"], k["ResourceId"]) for k in (rated, peer)}
    _wait_for(lambda: _verdicts(cfg, rule),
              lambda v: all(v.get(key) == "NON_COMPLIANT" for key in both),
              timeout_s=_budget_s(ctx, 240.0),
              what="the rule rating the account and the parameter key NON_COMPLIANT")

    unrated = {"ResourceType": "AWS::SSM::Parameter",
               "ResourceId": ctx.unique_name("sim2real-exc-unrated-")}
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_remediation_exceptions(ConfigRuleName=rule, ResourceKeys=[rated]),
        "NoSuchRemediationExceptionException",
    ))
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_remediation_exceptions(ConfigRuleName=rule, ResourceKeys=[peer]),
        "NoSuchRemediationExceptionException",
    ))

    got = _refusal(lambda: cfg.put_remediation_exceptions(
        ConfigRuleName=rule, ResourceKeys=[rated, unrated], Message=_NOTE
    ))
    want = ("InvalidParameterValueException",
            f"Could not find resources: {rule}: "
            f"({unrated['ResourceType']}, {unrated['ResourceId']})")
    assert got == want, f"the mixed batch answered {got!r}, expected {want!r}"

    held = _exceptions(cfg, rule)
    assert held == [], (
        f"a refused batch should store no exception, the rule lists {len(held)}: "
        f"{[(e['ResourceType'], e.get('Message')) for e in held]!r}"
    )

    # An exception put after the refusal must list; once it does, the refused batch's rated key
    # still lists nothing.
    control = cfg.put_remediation_exceptions(
        ConfigRuleName=rule, ResourceKeys=[peer], Message=_PEER_NOTE
    )
    assert control["FailedBatches"] == [], f"the second rated key was refused: {control!r}"
    after = _wait_for(lambda: _exceptions(cfg, rule), bool, timeout_s=_budget_s(ctx, 60.0),
                      what="the second rated key's exception")
    keyed = sorted((e["ResourceType"], e["ResourceId"] == peer["ResourceId"], e.get("Message"))
                   for e in after)
    assert keyed == [("AWS::SSM::Parameter", True, _PEER_NOTE)], (
        f"after the refused batch only the second rated key should list, got {keyed!r}"
    )

    alone = cfg.put_remediation_exceptions(
        ConfigRuleName=rule, ResourceKeys=[rated], Message=_NOTE
    )
    assert alone["FailedBatches"] == [], f"the rated key alone was refused: {alone!r}"

    listed = _wait_for(lambda: _exceptions(cfg, rule), lambda v: len(v) > 1,
                       timeout_s=_budget_s(ctx, 60.0), what="the rated key's exception")
    ids = {"AWS::::Account": account, "AWS::SSM::Parameter": peer["ResourceId"]}
    shape = sorted((e["ConfigRuleName"] == rule, e["ResourceType"],
                    e["ResourceId"] == ids.get(e["ResourceType"]), e.get("Message"))
                   for e in listed)
    assert shape == [(True, "AWS::::Account", True, _NOTE),
                     (True, "AWS::SSM::Parameter", True, _PEER_NOTE)], (
        f"the rule should list the account with message {_NOTE!r} beside the second key, "
        f"got {shape!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
