"""deploy-cfn-apigateway-apikey-change-set-stale-after-replacement-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigateway-apikey-change-set-stale-after-replacement-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_NODE = "PlannedKey"


def _tpl(key_name: str, note: str) -> str:
    props = {"Name": key_name, "Description": note, "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    resources = {_NODE: {"Type": "AWS::ApiGateway::ApiKey", "Properties": props}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _done(cfn, stack: str) -> str:
    """Stack status after polling past every *_IN_PROGRESS state."""
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(4)
    raise AssertionError(f"stack {stack} never left {status!r}")


def _destroy(cfn, stack: str) -> None:
    """Delete the stack and wait for it to vanish; a DELETE_FAILED raises."""
    cfn.delete_stack(StackName=stack)
    for _ in range(90):
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack} is DELETE_FAILED")
        time.sleep(4)
    raise AssertionError(f"stack {stack} outlived the delete wait")


def _plan(cfn, stack: str, label: str, body: str) -> None:
    cfn.create_change_set(StackName=stack, ChangeSetName=label, TemplateBody=body)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        status = cfn.describe_change_set(StackName=stack, ChangeSetName=label)["Status"]
        if status in ("CREATE_COMPLETE", "FAILED"):
            break
        time.sleep(2)
    assert status == "CREATE_COMPLETE", f"change set {label} ended {status!r}"


def _key(cfn, apigw, stack: str) -> dict:
    detail = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=_NODE)
    return apigw.get_api_key(apiKey=detail["StackResourceDetail"]["PhysicalResourceId"])


def _fails(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; success is an assertion failure."""
    try:
        ok = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {ok!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Executing a change set that replaces an ApiKey discards the stack's other pending change
    set: executing that one is refused and leaves the key as replaced, and a fresh plan applies.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-stale-")
    old_name = ctx.unique_name("sim2real-xsvc-st-a-")
    new_name = ctx.unique_name("sim2real-xsvc-st-b-")

    cfn.create_stack(
        StackName=stack, TemplateBody=_tpl(old_name, "v1"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _destroy(cfn, stack))
    status = _done(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    original = _key(cfn, apigw, stack)["id"]

    # Two plans against the same stack version: a rename (replacement) and a note edit.
    _plan(cfn, stack, "rename-key", _tpl(new_name, "v1"))
    _plan(cfn, stack, "edit-note", _tpl(old_name, "v2"))

    cfn.execute_change_set(StackName=stack, ChangeSetName="rename-key")
    status = _done(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"executing rename-key left the stack {status!r}"
    renamed = _key(cfn, apigw, stack)
    assert renamed["id"] != original and renamed["name"] == new_name, (
        f"after rename-key the stack's key reads name={renamed['name']!r}, "
        f"same id as before: {renamed['id'] == original}"
    )

    got = _fails(lambda: cfn.execute_change_set(StackName=stack, ChangeSetName="edit-note"))
    assert got == ("ChangeSetNotFound", "ChangeSet [edit-note] does not exist"), (
        f"executing the change set planned before the replacement answered {got!r}"
    )
    after_refusal = _key(cfn, apigw, stack)
    assert (after_refusal["id"], after_refusal["name"], after_refusal["description"]) == (
        renamed["id"],
        new_name,
        "v1",
    ), (
        f"the refused change set altered the key: name={after_refusal['name']!r} "
        f"description={after_refusal['description']!r}"
    )

    # The same edit, planned against the current stack, applies in place on the new key.
    _plan(cfn, stack, "edit-note", _tpl(new_name, "v2"))
    cfn.execute_change_set(StackName=stack, ChangeSetName="edit-note")
    status = _done(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"executing the re-planned edit-note left {status!r}"
    edited = _key(cfn, apigw, stack)
    assert (edited["id"], edited["description"]) == (renamed["id"], "v2"), (
        f"re-planned edit gave description={edited['description']!r}, "
        f"same key as the rename: {edited['id'] == renamed['id']}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
