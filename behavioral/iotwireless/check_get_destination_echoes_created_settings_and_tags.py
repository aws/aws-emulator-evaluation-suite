"""get-destination-echoes-created-settings-and-tags."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-destination-echoes-created-settings-and-tags"
GROUP = "destination-read"
SERVICES = ["iotwireless"]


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


def _wait_for(ctx, read, done, what: str):
    """Poll ``read`` until ``done`` accepts its value, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = max(10.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _tag_map(client, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in client.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDestination returns the name, ARN, rule expression, description and role a destination was
    created with, and the destination's tags follow TagResource and UntagResource.
    """
    wireless = ctx.client("iotwireless")
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    topic_root = ctx.unique_name("sim2real-uplinks")
    rule_name = ctx.unique_name("sim2real_echo_rule_").replace("-", "_")
    iot.create_topic_rule(
        ruleName=rule_name,
        topicRulePayload={
            "sql": f"SELECT * FROM '{topic_root}/in'",
            "actions": [],
            "ruleDisabled": True,
            "awsIotSqlVersion": "2016-03-23",
        },
        tags="sim2real=destination-read",
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_topic_rule(ruleName=rule_name), "ResourceNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-dst-echo-role-")[:64]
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
        Tags=[{"Key": "sim2real", "Value": "destination-read"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    publish = {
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
    iam.put_role_policy(RoleName=role_name, PolicyName="publish", PolicyDocument=json.dumps(publish))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish"), "NoSuchEntity"
        )
    )

    name = ctx.unique_name("sim2real-dst-echo-")
    description = "uplinks routed to a disabled rule"
    created = wireless.create_destination(
        Name=name,
        ExpressionType="RuleName",
        Expression=rule_name,
        Description=description,
        RoleArn=role_arn,
        Tags=[
            {"Key": "sim2real", "Value": "destination-read"},
            {"Key": "purpose", "Value": "echo"},
        ],
    )
    ctx.on_cleanup(
        _teardown(lambda: wireless.delete_destination(Name=name), "ResourceNotFoundException")
    )
    arn = created["Arn"]
    arn_shape = rf"^arn:aws[a-z-]*:iotwireless:{re.escape(ctx.region)}:\d{{12}}:Destination/{re.escape(name)}$"
    assert re.match(arn_shape, arn), f"CreateDestination returned an ARN of shape {arn!r}"
    assert arn.split(":")[4] == ctx.account, "the destination ARN names an account other than the caller's"
    assert created["Name"] == name, f"CreateDestination echoed Name {created['Name']!r}, expected {name!r}"

    got = wireless.get_destination(Name=name)
    observed = {k: got.get(k) for k in ("Arn", "Name", "ExpressionType", "Expression", "Description", "RoleArn")}
    expected = {
        "Arn": arn,
        "Name": name,
        "ExpressionType": "RuleName",
        "Expression": rule_name,
        "Description": description,
        "RoleArn": role_arn,
    }
    assert observed == expected, f"GetDestination returned {observed!r}, expected {expected!r}"

    tagged = _tag_map(wireless, arn)
    assert tagged == {"sim2real": "destination-read", "purpose": "echo"}, (
        f"ListTagsForResource on the new destination returned {tagged!r}"
    )

    wireless.tag_resource(ResourceArn=arn, Tags=[{"Key": "stage", "Value": "second"}])
    wireless.untag_resource(ResourceArn=arn, TagKeys=["purpose"])
    want_tags = {"sim2real": "destination-read", "stage": "second"}
    _wait_for(
        ctx,
        lambda: _tag_map(wireless, arn),
        lambda m: m == want_tags,
        f"the destination's tags becoming {want_tags!r}",
    )

    again = wireless.get_destination(Name=name)
    assert (again["Expression"], again["Description"]) == (rule_name, description), (
        f"tagging changed the destination's settings to {again['Expression']!r}, {again['Description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
