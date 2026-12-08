"""resource-policy-reads-rejected-once-opt-out-list-deleted."""

from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-reads-rejected-once-opt-out-list-deleted"
GROUP = "resource-policy"
SERVICES = ["pinpoint-sms-voice-v2"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sms-voice:[a-z0-9-]+:\d{12}:opt-out-list/[A-Za-z0-9_-]+$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Error.Code, Error.Message) of the refusal fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _policy(ctx, arn):
    """A policy letting only the owning account read the list."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "OwnAccountReadsList",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
                    "Action": ["sms-voice:DescribeOptOutLists", "sms-voice:DescribeOptedOutNumbers"],
                    "Resource": arn,
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted resource policy reads back as an empty policy while its opt-out list lives;
    once the list itself is deleted, reading or putting its policy is refused as not found.
    """
    client = ctx.client("pinpoint-sms-voice-v2")
    name = ctx.unique_name("sim2real-oopolicy-")

    made = client.create_opt_out_list(
        OptOutListName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: client.delete_opt_out_list(OptOutListName=n),
            "ResourceNotFoundException",
        )
    )
    arn = made["OptOutListArn"]
    assert _ARN.fullmatch(arn), f"OptOutListArn has an unexpected shape: {arn!r}"
    policy = _policy(ctx, arn)

    put = client.put_resource_policy(ResourceArn=arn, Policy=policy)
    assert json.loads(put["Policy"]) == json.loads(policy), (
        f"PutResourcePolicy echoed a different policy: {put['Policy']!r}"
    )
    held = client.get_resource_policy(ResourceArn=arn)
    assert held["ResourceArn"] == arn, "GetResourcePolicy answered for another resource"
    assert json.loads(held["Policy"]) == json.loads(policy), (
        f"GetResourcePolicy returned a different policy: {held['Policy']!r}"
    )

    removed = client.delete_resource_policy(ResourceArn=arn)
    assert json.loads(removed["Policy"]) == json.loads(policy), (
        f"DeleteResourcePolicy returned a different policy: {removed['Policy']!r}"
    )
    cleared = client.get_resource_policy(ResourceArn=arn)
    assert cleared["ResourceArn"] == arn, "GetResourcePolicy answered for another resource"
    assert cleared.get("Policy") == "{}", (
        f"after its deletion the list's policy reads {cleared.get('Policy')!r}, expected '{{}}'"
    )

    client.put_resource_policy(ResourceArn=arn, Policy=policy)
    again = client.get_resource_policy(ResourceArn=arn)
    assert json.loads(again["Policy"]) == json.loads(policy), (
        f"after putting the policy back GetResourcePolicy returned {again['Policy']!r}"
    )

    client.delete_opt_out_list(OptOutListName=name)
    # The refusal names the list by its name, even when the request named it by ARN.
    expected = (
        "ResourceNotFoundException",
        f'Resource Not Found - ResourceType="opt-out-list" ResourceId="{name}"',
    )
    gone = _refusal(lambda: client.describe_opt_out_lists(OptOutListNames=[name]))
    assert gone == expected, f"describing the deleted list answered {gone!r}"

    read = _refusal(lambda: client.get_resource_policy(ResourceArn=arn))
    assert read == expected, f"reading the deleted list's policy answered {read!r}"

    write = _refusal(lambda: client.put_resource_policy(ResourceArn=arn, Policy=policy))
    assert write == expected, f"putting a policy on the deleted list answered {write!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
