"""delete-remediation-exceptions-batch-with-a-missing-key-rejected-whole."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-remediation-exceptions-batch-with-a-missing-key-rejected-whole"
GROUP = "remediation"
SERVICES = ["config"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_HOLD_NOTE = "exempt while under review"
_NOT_FOUND = "Specified RemediationException could not be found."

# Rates the two parameter ids named in its environment NON_COMPLIANT on every invocation.
_HANDLER = '''
import datetime
import os

import boto3


def handler(event, context):
    stamp = datetime.datetime.now(datetime.timezone.utc)
    boto3.client("config").put_evaluations(
        Evaluations=[
            {
                "ComplianceResourceType": "AWS::SSM::Parameter",
                "ComplianceResourceId": os.environ[var],
                "ComplianceType": "NON_COMPLIANT",
                "OrderingTimestamp": stamp,
            }
            for var in ("FIRST_ID", "SECOND_ID")
        ],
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


def _cap(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _poll(read, done, *, timeout_s, what):
    """Read now, then every 2 s until ``done(value)``; raise quoting the last read at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _retry_code(code, call):
    """Retry ``call`` while it is refused with ``code`` (a just-created role not yet usable)."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refused(call):
    """The (code, message) ``call`` is refused with; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _role(ctx, iam, service, actions):
    """A role ``service`` may assume whose one inline policy allows ``actions``."""
    name = ctx.unique_name("sim2real-remexc-mix-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _own_recorder(ctx, cfg, role_arn):
    """A Region holds one customer managed recorder and rules need one: set any present one aside,
    put it back afterwards, and create a recorder of this check's own that is never started."""
    prior = [r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
             if not r.get("servicePrincipal")]
    running = {s["name"] for s in
               cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
               if s.get("recording")}
    keep = ("name", "roleARN", "recordingGroup", "recordingMode")

    def put_back():
        for rec in prior:
            cfg.put_configuration_recorder(
                ConfigurationRecorder={k: v for k, v in rec.items() if k in keep})
            if rec["name"] in running:
                cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"])

    ctx.on_cleanup(put_back)
    for rec in prior:
        if rec["name"] in running:
            cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"])
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])

    name = ctx.unique_name("sim2real-remexc-mix-")
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException"))
    _retry_code("InvalidRoleException", lambda: cfg.put_configuration_recorder(
        ConfigurationRecorder={
            "name": name, "roleARN": role_arn,
            "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::SSM::Parameter"]},
        }))


def _drop_log_group(logs, name, *, budget_s=90.0):
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clear = 0
    while clear < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clear = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clear += 1
        if clear < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s:.0f}s of deletes")
            time.sleep(2)


def _rating_function(ctx, lam, logs, role_arn, first_id, second_id):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("rate.py", _HANDLER)
    name = ctx.unique_name("sim2real-remexc-mix-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    arn = _retry_code("InvalidParameterValueException", lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="rate.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
        Environment={"Variables": {"FIRST_ID": first_id, "SECOND_ID": second_id}},
    ))["FunctionArn"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=name, StatementId="config-rule", Action="lambda:InvokeFunction",
                       Principal="config.amazonaws.com", SourceAccount=ctx.account)
    return arn


def _ratings(cfg, rule):
    """(type, id) -> compliance type for every key the rule has rated."""
    out, token = {}, None
    while True:
        page = cfg.get_compliance_details_by_config_rule(
            ConfigRuleName=rule, **({"NextToken": token} if token else {}))
        for r in page["EvaluationResults"]:
            q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            out[(q["ResourceType"], q["ResourceId"])] = r["ComplianceType"]
        token = page.get("NextToken")
        if not token:
            return out


def _held(cfg, rule):
    """Resource ids that hold a remediation exception on ``rule``, sorted."""
    ids, token = [], None
    while True:
        page = cfg.describe_remediation_exceptions(
            ConfigRuleName=rule, **({"NextToken": token} if token else {}))
        ids += [e["ResourceId"] for e in page["RemediationExceptions"]]
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DeleteRemediationExceptions is all or nothing: a batch pairing a key that holds an exception
    with one that holds none is refused whole as NoSuchRemediationExceptionException and the held
    exception stays listed; the held key sent alone is then accepted and its exception is gone."""
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")

    recorder_role = _role(ctx, iam, "config.amazonaws.com", ["config:Describe*"])
    rating_role = _role(ctx, iam, "lambda.amazonaws.com", ["config:PutEvaluations"])
    runbook_role = _role(ctx, iam, "ssm.amazonaws.com", ["ssm:GetAutomationExecution"])
    _own_recorder(ctx, cfg, recorder_role)

    held = {"ResourceType": "AWS::SSM::Parameter",
            "ResourceId": ctx.unique_name("sim2real-remexc-held-")}
    bare = {"ResourceType": "AWS::SSM::Parameter",
            "ResourceId": ctx.unique_name("sim2real-remexc-bare-")}
    fn_arn = _rating_function(ctx, lam, logs, rating_role, held["ResourceId"], bare["ResourceId"])

    rule = ctx.unique_name("sim2real-remexc-mix-")
    ctx.on_cleanup(_teardown(lambda: cfg.delete_config_rule(ConfigRuleName=rule),
                             "NoSuchConfigRuleException"))
    _retry_code("InsufficientPermissionsException", lambda: cfg.put_config_rule(ConfigRule={
        "ConfigRuleName": rule,
        "Source": {"Owner": "CUSTOM_LAMBDA", "SourceIdentifier": fn_arn, "SourceDetails": [{
            "EventSource": "aws.config", "MessageType": "ScheduledNotification",
            "MaximumExecutionFrequency": "TwentyFour_Hours"}]},
    }, Tags=[_LABEL]))

    runbook = ctx.unique_name("sim2real-remexc-mix-")
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))
    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON", Tags=[_LABEL],
        Content=json.dumps({
            "schemaVersion": "0.3",
            "assumeRole": "{{ AutomationAssumeRole }}",
            "parameters": {"AutomationAssumeRole": {"type": "String"},
                           "ParameterName": {"type": "String"}},
            "mainSteps": [{"name": "Pause", "action": "aws:sleep",
                           "inputs": {"Duration": "PT1S"}}],
        }))

    ctx.on_cleanup(_teardown(lambda: cfg.delete_remediation_configuration(ConfigRuleName=rule),
                             "NoSuchRemediationConfigurationException"))
    setup = cfg.put_remediation_configurations(RemediationConfigurations=[{
        "ConfigRuleName": rule, "TargetType": "SSM_DOCUMENT", "TargetId": runbook,
        "Automatic": False,
        "Parameters": {
            "AutomationAssumeRole": {"StaticValue": {"Values": [runbook_role]}},
            "ParameterName": {"ResourceValue": {"Value": "RESOURCE_ID"}},
        },
    }])
    assert setup["FailedBatches"] == [], f"the remediation configuration was refused: {setup!r}"

    both = {(k["ResourceType"], k["ResourceId"]) for k in (held, bare)}
    _poll(lambda: _ratings(cfg, rule),
          lambda r: all(r.get(k) == "NON_COMPLIANT" for k in both),
          timeout_s=_cap(ctx, 240.0), what="both parameter keys rated NON_COMPLIANT")

    for key in (held, bare):
        ctx.on_cleanup(_teardown(
            lambda k=key: cfg.delete_remediation_exceptions(ConfigRuleName=rule, ResourceKeys=[k]),
            "NoSuchRemediationExceptionException"))
    put = cfg.put_remediation_exceptions(ConfigRuleName=rule, ResourceKeys=[held],
                                         Message=_HOLD_NOTE)
    assert put["FailedBatches"] == [], f"the exception on the held key was refused: {put!r}"
    _poll(lambda: _held(cfg, rule), lambda ids: ids == [held["ResourceId"]],
          timeout_s=_cap(ctx, 60.0), what="the held key's exception listed alone")

    mixed = _refused(lambda: cfg.delete_remediation_exceptions(
        ConfigRuleName=rule, ResourceKeys=[held, bare]))
    assert mixed == ("NoSuchRemediationExceptionException", _NOT_FOUND), (
        f"the batch with a key holding no exception was answered {mixed!r}"
    )

    # The refusal removes nothing: three reads in a row still list the held key's exception.
    reads = [_held(cfg, rule) for _ in range(3)]
    assert reads == [[held["ResourceId"]]] * 3, (
        f"after the refused batch the rule listed {[len(r) for r in reads]!r} exceptions per read, "
        f"expected the held key's alone"
    )

    alone = cfg.delete_remediation_exceptions(ConfigRuleName=rule, ResourceKeys=[held])
    assert alone["FailedBatches"] == [], f"the held key sent alone was refused: {alone!r}"
    remaining = _poll(lambda: _held(cfg, rule), lambda ids: ids == [],
                      timeout_s=_cap(ctx, 60.0), what="the held key's exception removed")
    assert remaining == [], f"exceptions still listed after deleting the held key: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
