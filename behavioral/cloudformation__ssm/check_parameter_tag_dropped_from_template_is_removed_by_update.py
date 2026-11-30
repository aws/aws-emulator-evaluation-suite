"""parameter-tag-dropped-from-template-is-removed-by-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-tag-dropped-from-template-is-removed-by-update"
GROUP = "resource-tags"
SERVICES = ["cloudformation", "ssm"]

_TERMINAL_BUDGET_S = 240.0


def _wait_terminal(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _TERMINAL_BUDGET_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_TERMINAL_BUDGET_S}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _wait_terminal(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}")


def _template(user_tags: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {
                "Type": "AWS::SSM::Parameter",
                "Properties": {"Type": "String", "Value": "v1", "Tags": user_tags},
            },
        },
    })


def _user_tags(ssm, name: str) -> dict:
    tag_list = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {t["Key"]: t["Value"] for t in tag_list if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that drops one key from an AWS::SSM::Parameter's Tags removes that tag from
    the parameter, keeps the remaining tag, and leaves the parameter's value untouched.
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-behav-ssmtagrm-")
    first = {"sim2real": "true", "team": "blue"}
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_template(first))["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    created = _wait_terminal(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    name = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Param")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert _user_tags(ssm, name) == first, f"tags after create: {_user_tags(ssm, name)!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template({"sim2real": "true"}))
    updated = _wait_terminal(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended {updated['StackStatus']!r}: {updated.get('StackStatusReason')!r}"
    )
    after = _user_tags(ssm, name)
    assert after == {"sim2real": "true"}, (
        f"tags after the update dropped 'team': {after!r}, expected only {{'sim2real': 'true'}}"
    )
    value = ssm.get_parameter(Name=name)["Parameter"]["Value"]
    assert value == "v1", f"the parameter value changed to {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
