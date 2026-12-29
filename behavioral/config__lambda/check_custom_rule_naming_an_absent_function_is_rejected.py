"""custom-rule-naming-an-absent-function-is-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-rule-naming-an-absent-function-is-rejected"
GROUP = "cross-service"
SERVICES = ["config", "lambda"]

# Lambda can refuse a just-created execution role, and Config a just-added invoke grant, for a
# short while; both are retried on that code only.
_PROPAGATION_BUDGET_S = 120.0

_HANDLER = '''
def handler(event, context):
    return {"ok": True}
'''


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _with_propagation(call, code):
    """Run ``call``, retrying only ``code`` with backoff, at most ten attempts."""
    deadline = time.monotonic() + _PROPAGATION_BUDGET_S
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("ten attempts made without a result")


def _refusal(call):
    """The (code, message) a refused call returns; an accepted call fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was accepted; a refusal was expected")


def _periodic_rule(name, function_arn):
    return {
        "ConfigRuleName": name,
        "Source": {
            "Owner": "CUSTOM_LAMBDA",
            "SourceIdentifier": function_arn,
            "SourceDetails": [{"EventSource": "aws.config",
                               "MessageType": "ScheduledNotification",
                               "MaximumExecutionFrequency": "TwentyFour_Hours"}],
        },
    }


def _remove_rule(cfg, name) -> None:
    """Delete one rule, waiting out an evaluation in flight, then until it no longer lists."""
    for attempt in range(10):
        try:
            cfg.delete_config_rule(ConfigRuleName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    deadline = time.monotonic() + 240.0
    while time.monotonic() < deadline:
        try:
            cfg.describe_config_rules(ConfigRuleNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"rule {name!r} still described after its delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutConfigRule refuses a custom Lambda rule whose SourceIdentifier names a function that does
    not exist, InsufficientPermissionsException, and keeps no rule; the same rule naming a live
    function Config may invoke is accepted.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_develop-rules_lambda-functions.html
    """
    cfg = ctx.client("config")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-absfn-role")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    live = ctx.unique_name("sim2real-xsvc-absfn-live")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{live}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    live_arn = _with_propagation(lambda: lam.create_function(
        FunctionName=live, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=live),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(live)}",
        live_arn), f"CreateFunction returned ARN {live_arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=live, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=live, StatementId="config-rules", Action="lambda:InvokeFunction",
                       Principal="config.amazonaws.com", SourceAccount=ctx.account)

    # The absent function's ARN differs from the live one in its name alone.
    absent = ctx.unique_name("sim2real-xsvc-absfn-none")
    absent_arn = live_arn[: -len(live)] + absent
    refused_rule = ctx.unique_name("sim2real-xsvc-absfn-refused")
    ctx.on_cleanup(lambda: _remove_rule(cfg, refused_rule))
    got = _refusal(lambda: cfg.put_config_rule(ConfigRule=_periodic_rule(refused_rule, absent_arn)))
    assert got == ("InsufficientPermissionsException",
                   f"The AWS Lambda function {absent_arn} cannot be invoked. Check the specified "
                   f"function ARN, and check the function's permissions."), (
        f"PutConfigRule naming an absent function answered {got!r}")
    missing = _refusal(lambda: cfg.describe_config_rules(ConfigRuleNames=[refused_rule]))
    assert missing == ("NoSuchConfigRuleException",
                       "One or more ConfigRules provided in the request are invalid. "
                       "Please check the configRule names."), (
        f"the refused rule must not exist; DescribeConfigRules answered {missing!r}")

    accepted_rule = ctx.unique_name("sim2real-xsvc-absfn-accepted")
    ctx.on_cleanup(lambda: _remove_rule(cfg, accepted_rule))
    _with_propagation(lambda: cfg.put_config_rule(
        ConfigRule=_periodic_rule(accepted_rule, live_arn)), "InsufficientPermissionsException")
    rules = cfg.describe_config_rules(ConfigRuleNames=[accepted_rule])["ConfigRules"]
    assert [(r["ConfigRuleName"], r["Source"]["SourceIdentifier"]) for r in rules] == [
        (accepted_rule, live_arn)], (
        f"DescribeConfigRules for the accepted rule returned "
        f"{[(r.get('ConfigRuleName'), r.get('Source', {}).get('SourceIdentifier')) for r in rules]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
