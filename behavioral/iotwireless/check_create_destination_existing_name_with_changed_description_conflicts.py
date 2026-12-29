"""create-destination-existing-name-with-changed-description-conflicts."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-destination-existing-name-with-changed-description-conflicts"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDestination naming an existing destination with a changed description is refused with
    ConflictException for the existing name and leaves the destination as first created; the
    original request sent again with its client token still succeeds with the same ARN.
    """
    wireless = ctx.client("iotwireless")
    iam = ctx.client("iam")

    topic = ctx.unique_name("sim2real-token-topic")
    role_name = ctx.unique_name("sim2real-dst-token-")[:64]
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

    name = ctx.unique_name("sim2real-dst-token-")
    token = ctx.unique_name("tok-spent-")[:64]
    request = {
        "Name": name,
        "ExpressionType": "MqttTopic",
        "Expression": topic,
        "Description": "uplinks for the first request",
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

    changed = {**request, "Description": "uplinks for a changed request"}
    got = _refusal(lambda: wireless.create_destination(**changed))
    exists = (
        "Cannot complete the step because resource already exists, "
        f"with resource type Destination, resource Id {name}"
    )
    assert got == ("ConflictException", exists), (
        f"the existing name sent with a changed description was refused with {got!r}"
    )

    kept = wireless.get_destination(Name=name)
    observed = (kept["Arn"], kept.get("Description"), kept["Expression"])
    assert observed == (first["Arn"], request["Description"], topic), (
        f"after the refusal the destination reads description {kept.get('Description')!r}, "
        f"expression {kept['Expression']!r}, same ARN: {kept['Arn'] == first['Arn']!r}"
    )

    replay = wireless.create_destination(**request)
    assert (replay["Arn"], replay["Name"]) == (first["Arn"], name), (
        f"replaying the original request returned {replay['Name']!r}, "
        f"same ARN: {replay['Arn'] == first['Arn']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
