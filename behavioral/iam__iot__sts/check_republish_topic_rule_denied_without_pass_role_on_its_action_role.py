"""republish-topic-rule-denied-without-pass-role-on-its-action-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "republish-topic-rule-denied-without-pass-role-on-its-action-role"
GROUP = "pass-role-rule"
SERVICES = ["iam", "iot", "sts"]

_TAG = {"Key": "sim2real", "Value": "iot-rule-pass-role"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retrying(ctx, fn, *codes: str):
    """``fn()``, retried on ``codes`` while a fresh change is not yet visible (at most 10 tries)."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            if (attempt == 9 or exc.response["Error"]["Code"] not in codes
                    or (left is not None and left < 60)):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _make_role(ctx, iam, name: str, principal: dict, policy: dict) -> str:
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered an ARN not shaped arn:<partition>:iam::<account>:role/{name}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _session_client(ctx, sts, role_arn: str):
    creds = _retrying(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="rules")["Credentials"], "AccessDenied")
    return ctx.client("iot", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTopicRule with a republish action is refused for a caller without iam:PassRole on the
    action's roleArn and leaves no rule; a twin caller that may pass the role creates it.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/republish-rule-action.html
    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_iot.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    sts = ctx.client("sts")
    base = ctx.unique_name("sim2real-xsvc-rpr")
    stem = base.replace("-", "_")
    out_topic = f"{stem}/out"

    probe = _make_role(ctx, iam, f"{base}-pub", {"Service": "iot.amazonaws.com"}, {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iot:Publish", "Resource": "*"}],
    })
    partition = probe.split(":")[1]
    rule_arn_base = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:rule"
    allowed_rule, held_rule = f"{stem}_allowed", f"{stem}_held"
    # IoT answers a rule that does not exist with UnauthorizedException on reads and deletes.
    for rule in (allowed_rule, held_rule):
        ctx.on_cleanup(_teardown(lambda r=rule: iot.delete_topic_rule(ruleName=r),
                                 "ResourceNotFoundException", "UnauthorizedException"))

    def policy_for(rule: str, may_pass: bool) -> dict:
        statements = [{"Effect": "Allow", "Action": ["iot:CreateTopicRule", "iot:TagResource"],
                       "Resource": f"{rule_arn_base}/{rule}"}]
        if may_pass:
            statements.append({"Effect": "Allow", "Action": "iam:PassRole", "Resource": probe})
        return {"Version": "2012-10-17", "Statement": statements}

    account = {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}
    held_caller = f"{base}-held"
    held_iot = _session_client(ctx, sts, _make_role(
        ctx, iam, held_caller, account, policy_for(held_rule, False)))
    allowed_iot = _session_client(ctx, sts, _make_role(
        ctx, iam, f"{base}-allow", account, policy_for(allowed_rule, True)))

    def payload(source: str) -> dict:
        return {"sql": f"SELECT * FROM '{stem}/{source}'", "ruleDisabled": False,
                "awsIotSqlVersion": "2016-03-23",
                "actions": [{"republish": {"roleArn": probe, "topic": out_topic, "qos": 0}}]}

    def create(client, rule: str):
        return client.create_topic_rule(ruleName=rule, topicRulePayload=payload(rule),
                                        tags=f"{_TAG['Key']}={_TAG['Value']}")

    # The held caller's grant was written first, so once the allowed caller succeeds that earlier
    # grant is in effect as well.
    # UnrecognizedClientException answers a fresh session's token until its role reaches IoT.
    _retrying(ctx, lambda: create(allowed_iot, allowed_rule), "AccessDeniedException",
              "UnrecognizedClientException")

    code, message = _refusal(lambda: _retrying(
        ctx, lambda: create(held_iot, held_rule), "UnrecognizedClientException"))
    assert code == "AccessDeniedException", f"create without PassRole was refused with {code!r}"
    session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{held_caller}/rules"
    expected = (f"User: {session} is not authorized to perform: iam:PassRole on resource: "
                f"{probe} because no identity-based policy allows the iam:PassRole action")
    assert message == expected, f"PassRole refusal message was {message!r}, expected {expected!r}"

    code, message = _refusal(lambda: iot.get_topic_rule(ruleName=held_rule))
    assert code == "UnauthorizedException", f"the refused rule reads back with {code!r}"
    assert message == f"Access to topic rule '{held_rule}' was denied", (
        f"the refused rule's read-back message was {message!r}"
    )

    rule = _retrying(ctx, lambda: iot.get_topic_rule(ruleName=allowed_rule),
                     "UnauthorizedException")
    assert rule["ruleArn"] == f"{rule_arn_base}/{allowed_rule}", (
        f"GetTopicRule answered ruleArn {rule['ruleArn']!r}"
    )
    actions = rule["rule"]["actions"]
    assert actions == [{"republish": {"roleArn": probe, "topic": out_topic, "qos": 0}}], (
        f"the created rule's actions read back as {actions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
