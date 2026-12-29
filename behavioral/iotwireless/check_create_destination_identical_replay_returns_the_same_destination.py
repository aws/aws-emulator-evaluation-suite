"""create-destination-identical-replay-returns-the-same-destination."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-destination-identical-replay-returns-the-same-destination"
GROUP = "destination-idempotency"
SERVICES = ["iotwireless"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _own_listings(wireless, name: str) -> list[dict]:
    """Every ListDestinations entry carrying ``name``, across all pages."""
    found, token = [], None
    while True:
        page = wireless.list_destinations(MaxResults=100, **({"NextToken": token} if token else {}))
        found.extend(d for d in page.get("DestinationList", []) if d.get("Name") == name)
        token = page.get("NextToken")
        if not token:
            return found


def _until(ctx, read, done, what: str):
    """Read until ``done`` holds, bounded by the time the check has left."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDestination sent again with the same client token and identical parameters succeeds with
    the first call's ARN and leaves one destination, while the same name under a fresh token is
    refused with ConflictException.
    """
    wireless = ctx.client("iotwireless")
    iam = ctx.client("iam")

    topic = ctx.unique_name("sim2real-replay-topic")
    role_name = ctx.unique_name("sim2real-dst-replay-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iotwireless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned a role ARN not of the form arn:<partition>:iam::<account>:role/<name>: {role_arn!r}"
    )
    allow_publish = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iot:Publish",
            "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{topic}",
        }],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="publish-uplinks", PolicyDocument=json.dumps(allow_publish)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish-uplinks"),
        "NoSuchEntity",
    ))

    name = ctx.unique_name("sim2real-dst-replay-")
    token = ctx.unique_name("tok-replay-")[:64]
    request = {
        "Name": name,
        "ExpressionType": "MqttTopic",
        "Expression": topic,
        "Description": "uplinks republished to one topic",
        "RoleArn": role_arn,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
        "ClientRequestToken": token,
    }

    first = wireless.create_destination(**request)
    ctx.on_cleanup(_teardown(lambda: wireless.delete_destination(Name=name), "ResourceNotFoundException"))
    assert first["Name"] == name, f"CreateDestination echoed Name {first['Name']!r}, expected {name!r}"
    destination_arn = rf"arn:[^:]+:iotwireless:{re.escape(ctx.region)}:{ctx.account}:Destination/{re.escape(name)}"
    assert re.fullmatch(destination_arn, first.get("Arn") or ""), (
        f"CreateDestination returned an ARN not of the form "
        f"arn:<partition>:iotwireless:<region>:<account>:Destination/<name>: {first.get('Arn')!r}"
    )
    _until(ctx, lambda: _own_listings(wireless, name), lambda rows: len(rows) > 0,
           "the destination appearing in ListDestinations")

    second = wireless.create_destination(**request)
    assert (second["Arn"], second["Name"]) == (first["Arn"], first["Name"]), (
        f"the replay returned {second['Name']!r} with an ARN equal to the first: "
        f"{second['Arn'] == first['Arn']!r}"
    )

    fresh_token = ctx.unique_name("tok-other-")[:64]
    got = _refusal(lambda: wireless.create_destination(**{**request, "ClientRequestToken": fresh_token}))
    exists = (
        "Cannot complete the step because resource already exists, "
        f"with resource type Destination, resource Id {name}"
    )
    assert got == ("ConflictException", exists), (
        f"the same name under a fresh token was refused with {got!r}"
    )

    read = wireless.get_destination(Name=name)
    observed = {k: read.get(k) for k in ("Arn", "Expression", "ExpressionType", "Description", "RoleArn")}
    expected = {
        "Arn": first["Arn"],
        "Expression": topic,
        "ExpressionType": "MqttTopic",
        "Description": request["Description"],
        "RoleArn": role_arn,
    }
    assert observed == expected, f"GetDestination after the replay returned {observed!r}, expected {expected!r}"

    # Listed again only after the replay answered: a replay that added a second row under the
    # same name shows here as two entries.
    listed = _own_listings(wireless, name)
    assert [row.get("Arn") for row in listed] == [first["Arn"]], (
        f"ListDestinations holds {len(listed)} entries named for the destination after the replay"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
