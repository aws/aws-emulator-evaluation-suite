"""list-destinations-tracks-create-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-destinations-tracks-create-and-delete"
GROUP = "destination-listing"
SERVICES = ["iotwireless"]

_FIELDS = ("Arn", "Name", "ExpressionType", "Expression", "Description", "RoleArn")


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


def _listed(client, names: set[str]) -> dict:
    """Every listed destination among ``names``, keyed by name, across all pages."""
    found, token = {}, None
    while True:
        page = client.list_destinations(**({"NextToken": token} if token else {}))
        for entry in page["DestinationList"]:
            if entry["Name"] in names:
                found[entry["Name"]] = {k: entry.get(k) for k in _FIELDS}
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDestinations lists each new destination with the settings it was created with, and a
    deleted destination leaves the listing while its sibling stays and reads of it are refused.
    """
    wireless = ctx.client("iotwireless")
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    topic_root = ctx.unique_name("sim2real-listing")
    rule_name = ctx.unique_name("sim2real_listing_rule_").replace("-", "_")
    iot.create_topic_rule(
        ruleName=rule_name,
        topicRulePayload={
            "sql": f"SELECT * FROM '{topic_root}/in'",
            "actions": [],
            "ruleDisabled": True,
            "awsIotSqlVersion": "2016-03-23",
        },
        tags="sim2real=destination-listing",
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_topic_rule(ruleName=rule_name), "ResourceNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-dst-list-role-")[:64]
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
        Tags=[{"Key": "sim2real", "Value": "destination-listing"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {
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
    iam.put_role_policy(RoleName=role_name, PolicyName="route", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="route"), "NoSuchEntity")
    )

    to_rule = ctx.unique_name("sim2real-dst-rule-")
    to_topic = ctx.unique_name("sim2real-dst-topic-")
    specs = {
        to_rule: {"ExpressionType": "RuleName", "Expression": rule_name, "Description": "via rule"},
        to_topic: {"ExpressionType": "MqttTopic", "Expression": f"{topic_root}/out", "Description": "via topic"},
    }
    expected = {}
    for name, spec in specs.items():
        made = wireless.create_destination(
            Name=name,
            RoleArn=role_arn,
            Tags=[{"Key": "sim2real", "Value": "destination-listing"}],
            **spec,
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: wireless.delete_destination(Name=n), "ResourceNotFoundException")
        )
        assert made["Name"] == name, f"CreateDestination echoed Name {made['Name']!r}, expected {name!r}"
        assert made["Arn"].endswith(f":Destination/{name}"), (
            f"CreateDestination returned an ARN of shape {made['Arn']!r}"
        )
        expected[name] = {"Arn": made["Arn"], "Name": name, "RoleArn": role_arn, **spec}

    both = _wait_for(
        ctx,
        lambda: _listed(wireless, set(specs)),
        lambda found: set(found) == set(specs),
        "both new destinations appearing in ListDestinations",
    )
    assert both == expected, f"ListDestinations entries were {both!r}, expected {expected!r}"

    wireless.delete_destination(Name=to_rule)
    remaining = _wait_for(
        ctx,
        lambda: _listed(wireless, set(specs)),
        lambda found: to_rule not in found,
        "the deleted destination leaving ListDestinations",
    )
    assert remaining == {to_topic: expected[to_topic]}, (
        f"after deleting one destination the listing held {remaining!r}, expected only its sibling"
    )

    code, message = _error(lambda: wireless.get_destination(Name=to_rule))
    assert (code, message) == ("ResourceNotFoundException", "Destination doesn't exist"), (
        f"GetDestination on the deleted destination gave {code!r}: {message!r}"
    )
    code, _ = _error(lambda: wireless.update_destination(Name=to_rule, Description="after delete"))
    assert code == "ResourceNotFoundException", (
        f"UpdateDestination on the deleted destination gave {code!r}"
    )
    sibling = wireless.get_destination(Name=to_topic)
    assert sibling["Expression"] == f"{topic_root}/out", (
        f"the surviving destination's expression became {sibling['Expression']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
