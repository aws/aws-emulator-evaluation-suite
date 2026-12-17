"""start-config-rules-evaluation-with-unknown-rule-in-batch-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-config-rules-evaluation-with-unknown-rule-in-batch-rejected"
GROUP = "evaluation"
SERVICES = ["config"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_TYPE = "AWS::S3::Bucket"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
# The recorder reads only the one type it records.
_READ_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["s3:ListAllMyBuckets", "s3:GetBucketLocation",
                              "s3:GetBucketVersioning", "s3:GetBucketTagging"],
                   "Resource": "*"}],
})


def _throttle_safe(fn, attempts=8):
    """Run ``fn``, backing off only on Config's throttling answer."""
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or n == attempts - 1:
                raise
            time.sleep(min(2 ** n, 20))
    raise AssertionError("unreachable")


def _gone(undo, *missing):
    """A teardown that raises unless ``undo`` succeeds or reports one of ``missing``."""

    def run_undo():
        try:
            _throttle_safe(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _make_recorder(ctx, cfg, iam, prefix):
    """An unstarted recorder for one type, which PutConfigRule requires to exist."""
    role = ctx.unique_name(f"{prefix}role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="recorder-read", PolicyDocument=_READ_POLICY)
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="recorder-read"),
                         "NoSuchEntity"))
    name = ctx.unique_name(f"{prefix}rec-")
    body = {"name": name, "roleARN": arn,
            "recordingGroup": {"allSupported": False, "resourceTypes": [_TYPE]}}
    for n in range(10):
        try:
            _throttle_safe(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            # A just-created role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or n == 9:
                raise
            time.sleep(min(2 ** n, 10))
    ctx.on_cleanup(_gone(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
                         "NoSuchConfigurationRecorderException"))


def _delete_rule(cfg, name):
    """Delete the rule, waiting out an in-flight evaluation, until a read finds it gone."""
    deadline = time.monotonic() + 120
    while True:
        try:
            _throttle_safe(lambda: cfg.delete_config_rule(ConfigRuleName=name))
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    while time.monotonic() < deadline:
        try:
            _throttle_safe(lambda: cfg.describe_config_rules(ConfigRuleNames=[name]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"rule {name} still listed 120 s after its delete")


def _poll(read, done, what, budget_s=180):
    """``read()`` until ``done(result)``; raises naming ``what`` and the last result."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s} s; last read {got!r}")
        time.sleep(2)

_FN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_FN_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"},
    ],
})
# The rule's own parameters choose the verdict the function reports for the account.
_FN_SOURCE = '''import json
import boto3


def handler(event, context):
    params = json.loads(event.get("ruleParameters") or "{}")
    stamp = json.loads(event["invokingEvent"])["notificationCreationTime"]
    boto3.client("config").put_evaluations(
        Evaluations=[{
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": event["accountId"],
            "ComplianceType": params["verdict"],
            "Annotation": params["note"],
            "OrderingTimestamp": stamp,
        }],
        ResultToken=event["resultToken"],
    )
'''


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _reap_log_group(logs, name, reads=3, budget_s=90.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raises past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s} s")
            time.sleep(2)


def _evaluator(ctx, prefix):
    """A function Config may invoke, which reports the verdict its rule's parameters name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name(f"{prefix}fnrole-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_FN_TRUST,
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="report", PolicyDocument=_FN_POLICY)
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="report"),
                         "NoSuchEntity"))
    fn = ctx.unique_name(f"{prefix}fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    code = _zip(_FN_SOURCE)
    for n in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": code}, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role cannot be assumed by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or n == 9:
                raise
            time.sleep(min(2 ** n, 10))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=fn, StatementId="config-invoke", Action="lambda:InvokeFunction",
                       Principal="config.amazonaws.com", SourceAccount=ctx.account)
    return arn


def _custom_rule(ctx, cfg, prefix, fn_arn, verdict, note):
    """A periodic custom rule backed by ``fn_arn`` that reports ``verdict`` for the account."""
    name = ctx.unique_name(f"{prefix}rule-")
    _throttle_safe(lambda: cfg.put_config_rule(
        ConfigRule={
            "ConfigRuleName": name,
            "Source": {"Owner": "CUSTOM_LAMBDA", "SourceIdentifier": fn_arn,
                       "SourceDetails": [{"EventSource": "aws.config",
                                          "MessageType": "ScheduledNotification",
                                          "MaximumExecutionFrequency": "TwentyFour_Hours"}]},
            "InputParameters": json.dumps({"verdict": verdict, "note": note}),
            "MaximumExecutionFrequency": "TwentyFour_Hours",
        },
        Tags=_TAGS,
    ))
    ctx.on_cleanup(lambda: _delete_rule(cfg, name))
    return name


def _start(cfg, names):
    """StartConfigRulesEvaluation, waiting out the once-a-minute bound a rule's own run holds."""
    for n in range(8):
        try:
            return _throttle_safe(lambda: cfg.start_config_rules_evaluation(ConfigRuleNames=names))
        except ClientError as exc:
            # A rule still running or being updated refuses a new start until it settles.
            if exc.response["Error"]["Code"] not in ("LimitExceededException",
                                                     "ResourceInUseException") or n == 7:
                raise
            time.sleep(min(2 * 2 ** n, 30))


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


def _last_run(cfg, rule):
    """When the rule's function last reported successfully, or None before its first run."""
    rows = _throttle_safe(lambda: cfg.describe_config_rule_evaluation_status(
        ConfigRuleNames=[rule]))["ConfigRulesEvaluationStatus"]
    assert [r["ConfigRuleName"] for r in rows] == [rule], f"status named {len(rows)} rules"
    return rows[0].get("LastSuccessfulInvocationTime")


def _accepted_at(response):
    """The server's clock when it accepted the request, from the response's Date header."""
    return parsedate_to_datetime(response["ResponseMetadata"]["HTTPHeaders"]["date"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A StartConfigRulesEvaluation batch naming one rule that does not exist is refused whole: the
    real rule in it is not run, while the same rule started alone runs before and after.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluating-your-resources.html
    """
    cfg = ctx.client("config")
    _make_recorder(ctx, cfg, ctx.client("iam"), "sim2real-cfgsre-")
    fn_arn = _evaluator(ctx, "sim2real-cfgsre-")
    rule = _custom_rule(ctx, cfg, "sim2real-cfgsre-", fn_arn, "COMPLIANT", "checked")
    missing = ctx.unique_name("sim2real-cfgsre-absent-")

    # Creating a periodic rule runs it once on its own, so each started run is told apart by
    # the server time at which its start was accepted.
    began = time.monotonic()
    accepted = _accepted_at(_start(cfg, [rule]))
    first = _poll(lambda: _last_run(cfg, rule), lambda t: t is not None and t > accepted,
                  "the rule started alone running its function", budget_s=300)
    latency = time.monotonic() - began
    window = max(10.0, 3 * latency)

    # A run Config queued on its own may still land: settle on the newest run before refusing.
    give_up = time.monotonic() + 300
    steady_from = time.monotonic()
    while time.monotonic() - steady_from < window:
        seen = _last_run(cfg, rule)
        if seen != first:
            first, steady_from = seen, time.monotonic()
        if time.monotonic() > give_up:
            raise AssertionError("the rule's last run time kept moving for 300 s")
        time.sleep(2)

    refused = _refusal(lambda: cfg.start_config_rules_evaluation(ConfigRuleNames=[rule, missing]))
    assert refused == (
        "NoSuchConfigRuleException",
        f"The ConfigRule '{missing}' provided in the request is invalid. "
        "Please check the configRule name.",
    ), f"a batch naming a rule that does not exist answered {refused!r}"

    # Hold for three times the run the rule took when started alone: no newer run may appear.
    deadline = time.monotonic() + window
    later = []
    while time.monotonic() < deadline:
        seen = _last_run(cfg, rule)
        if seen != first:
            later.append(seen)
        time.sleep(2)
    assert later == [], f"the refused batch still ran the rule: {len(later)} newer reads"

    accepted = _accepted_at(_start(cfg, [rule]))
    second = _poll(lambda: _last_run(cfg, rule), lambda t: t is not None and t > accepted,
                   "the rule started alone again running its function", budget_s=300)
    assert second > first, f"the second run's time {second!r} is not after the first {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
