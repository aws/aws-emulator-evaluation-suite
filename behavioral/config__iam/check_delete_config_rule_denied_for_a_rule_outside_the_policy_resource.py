"""delete-config-rule-denied-for-a-rule-outside-the-policy-resource."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-config-rule-denied-for-a-rule-outside-the-policy-resource"
GROUP = "authorization"
SERVICES = ["config", "iam"]

_ACTION = "config:DeleteConfigRule"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn):
    """(code, message) of a refused call; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {out!r}")


def _tolerating(undo, *gone_codes):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _backoff(fn, retry_codes, attempts=9):
    """Call ``fn`` until it stops raising one of ``retry_codes`` (IAM and STS propagation)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _drop_role(iam, name):
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _new_role(ctx, iam, prefix, principal):
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    return name, arn


def _clear_recorders(ctx, cfg):
    """Config keeps one customer-managed recorder per Region: set any present one aside, put it back last."""
    present = [
        r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    running = {
        s["name"]
        for s in cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
        if s.get("recording")
    }

    def put_back():
        for r in present:
            body = {k: r[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in r}
            cfg.put_configuration_recorder(ConfigurationRecorder=body)
            if r["name"] in running:
                cfg.start_configuration_recorder(ConfigurationRecorderName=r["name"])

    ctx.on_cleanup(put_back)
    for r in present:
        if r["name"] in running:
            cfg.stop_configuration_recorder(ConfigurationRecorderName=r["name"])
        cfg.delete_configuration_recorder(ConfigurationRecorderName=r["name"])


def _own_recorder(ctx, cfg, iam):
    """A stopped recorder of this check's own, which a rule needs to exist."""
    _clear_recorders(ctx, cfg)
    role_name, role_arn = _new_role(
        ctx, iam, "sim2real-xsvc-rec-", {"Service": "config.amazonaws.com"}
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="describe-queues",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["sqs:GetQueueAttributes", "sqs:ListQueues"],
                           "Resource": "*"}],
        }),
    )
    name = ctx.unique_name("sim2real-xsvc-rec-")
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                           "resourceTypes": ["AWS::SQS::Queue"]},
    }
    _backoff(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body),
             ("InvalidRoleException",))
    ctx.on_cleanup(_tolerating(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException"))


def _delete_rule(cfg, name):
    """Start the rule's deletion unless Config already removed it or is removing it."""
    if _state(cfg, name) in _REMOVED:
        return
    try:
        cfg.delete_config_rule(ConfigRuleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchConfigRuleException":
            raise


_GUARD = 'rule queue_is_typed { resourceType == "AWS::SQS::Queue" }'


def _guard_rule(ctx, cfg, prefix):
    """A Guard custom-policy rule over queues, returning its name and ARN."""
    name = ctx.unique_name(prefix)
    cfg.put_config_rule(
        ConfigRule={
            "ConfigRuleName": name,
            "Scope": {"ComplianceResourceTypes": ["AWS::SQS::Queue"]},
            "Source": {
                "Owner": "CUSTOM_POLICY",
                "SourceDetails": [{"EventSource": "aws.config",
                                   "MessageType": "ConfigurationItemChangeNotification"}],
                "CustomPolicyDetails": {"PolicyRuntime": "guard-2.x.x", "PolicyText": _GUARD},
            },
        },
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda n=name: _delete_rule(cfg, n))
    arn = cfg.describe_config_rules(ConfigRuleNames=[name])["ConfigRules"][0]["ConfigRuleArn"]
    return name, arn


_REMOVED = (None, "DELETING", "DELETING_RESULTS")


def _assert_removed(cfg, rule):
    """An accepted delete leaves the rule gone or deleting; Config finishes it in the background."""
    state = _state(cfg, rule)
    assert state in _REMOVED, (
        f"after an accepted delete the rule is {state!r}, expected one of {_REMOVED!r}"
    )


def _settle(ctx, cfg, rule):
    """Give Config's background delete a bounded while to finish; a rule still deleting is fine."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(180.0, (left or 300.0) - 120.0)
    delay = 1.0
    while time.monotonic() < deadline and _state(cfg, rule) is not None:
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _state(cfg, rule):
    """The rule's ConfigRuleState, or None once Config no longer knows the rule."""
    try:
        return cfg.describe_config_rules(ConfigRuleNames=[rule])["ConfigRules"][0]["ConfigRuleState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
            return None
        raise


def _grant(iam, role, arns):
    iam.put_role_policy(
        RoleName=role,
        PolicyName="delete-rules",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": arns}],
        }),
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A policy granting DeleteConfigRule on one rule's ARN starts that rule's deletion, while deleting
    another rule is refused AccessDeniedException and leaves it ACTIVE until its ARN is granted too.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/security_iam_id-based-policy-examples.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    _own_recorder(ctx, cfg, iam)
    granted, granted_arn = _guard_rule(ctx, cfg, "sim2real-xsvc-da-")
    other, other_arn = _guard_rule(ctx, cfg, "sim2real-xsvc-db-")

    deleter, deleter_arn = _new_role(
        ctx, iam, "sim2real-xsvc-dl-", {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    )
    _grant(iam, deleter, [granted_arn])
    session = ctx.unique_name("s-")
    assumed = _backoff(
        lambda: sts.assume_role(RoleArn=deleter_arn, RoleSessionName=session), ("AccessDenied",)
    )
    caller = assumed["AssumedRoleUser"]["Arn"]
    creds = assumed["Credentials"]
    scoped = ctx.client("config", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    _backoff(lambda: scoped.delete_config_rule(ConfigRuleName=granted),
             ("AccessDeniedException", "UnrecognizedClientException"))
    _assert_removed(cfg, granted)
    _settle(ctx, cfg, granted)

    code, message = _refusal(lambda: scoped.delete_config_rule(ConfigRuleName=other))
    expected = (
        f"User: {caller} is not authorized to perform: {_ACTION} on resource: {other} "
        f"because no identity-based policy allows the {_ACTION} action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"deleting a rule outside the policy's Resource gave {(code, message)!r}, expected "
        f"{('AccessDeniedException', expected)!r}"
    )
    kept = _state(cfg, other)
    assert kept == "ACTIVE", f"the rule whose delete was refused is {kept!r}, expected 'ACTIVE'"

    _grant(iam, deleter, [granted_arn, other_arn])
    _backoff(lambda: scoped.delete_config_rule(ConfigRuleName=other), ("AccessDeniedException",))
    _assert_removed(cfg, other)
    _settle(ctx, cfg, other)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
