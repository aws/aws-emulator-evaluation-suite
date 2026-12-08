"""update-destination-unknown-expression-type-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-unknown-expression-type-rejected"
GROUP = "destination-update"
SERVICES = ["iotwireless"]

_KEPT = ("ExpressionType", "Expression", "Description", "RoleArn")


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeds or the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _settings(client, name: str) -> dict:
    got = client.get_destination(Name=name)
    return {k: got.get(k) for k in _KEPT}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDestination changes only the members it names, refuses an ExpressionType outside its enum
    without applying any member of that request, and accepts the same request with MqttTopic.
    """
    wireless = ctx.client("iotwireless")
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    topic_root = ctx.unique_name("sim2real-retarget")
    rule_name = ctx.unique_name("sim2real_retarget_rule_").replace("-", "_")
    iot.create_topic_rule(
        ruleName=rule_name,
        topicRulePayload={
            "sql": f"SELECT * FROM '{topic_root}/in'",
            "actions": [],
            "ruleDisabled": True,
            "awsIotSqlVersion": "2016-03-23",
        },
        tags="sim2real=destination-update",
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_topic_rule(ruleName=rule_name), "ResourceNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-dst-upd-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "iotwireless.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "destination-update"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:DescribeEndpoint", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": "iot:Publish",
                "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{topic_root}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="forward", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="forward"), "NoSuchEntity")
    )

    name = ctx.unique_name("sim2real-dst-upd-")
    wireless.create_destination(
        Name=name,
        ExpressionType="RuleName",
        Expression=rule_name,
        Description="first",
        RoleArn=role_arn,
        Tags=[{"Key": "sim2real", "Value": "destination-update"}],
    )
    ctx.on_cleanup(
        _teardown(lambda: wireless.delete_destination(Name=name), "ResourceNotFoundException")
    )

    wireless.update_destination(Name=name, Description="second")
    partial = _settings(wireless, name)
    want = {"ExpressionType": "RuleName", "Expression": rule_name, "Description": "second", "RoleArn": role_arn}
    assert partial == want, f"a Description-only update left the destination as {partial!r}, expected {want!r}"

    topic = f"{topic_root}/out"
    code, message = _error(
        lambda: wireless.update_destination(
            Name=name, ExpressionType="KinesisStream", Expression=topic, Description="third"
        )
    )
    assert code == "ValidationException", f"an ExpressionType outside the enum gave {code!r}: {message!r}"
    accepted = {
        "1 validation error detected: Value at 'expressionType' failed to satisfy constraint: Member must satisfy enum value set: [RuleName, MqttTopic]",  # noqa: E501
        "1 validation error detected: Value at 'expressionType' failed to satisfy constraint: Member must satisfy enum value set: [RuleName, MqttTopic, SnsTopic]",  # noqa: E501
    }
    assert message in accepted, f"the enum refusal carried message {message!r}"
    unchanged = _settings(wireless, name)
    assert unchanged == want, f"the refused update still changed the destination to {unchanged!r}"

    wireless.update_destination(Name=name, ExpressionType="MqttTopic", Expression=topic, Description="third")
    applied = _settings(wireless, name)
    want = {"ExpressionType": "MqttTopic", "Expression": topic, "Description": "third", "RoleArn": role_arn}
    assert applied == want, f"the MqttTopic update left the destination as {applied!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
