"""change-set-access-point-bucket-ref-to-undeclared-resource-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-access-point-bucket-ref-to-undeclared-resource-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]


def _template(bucket_logical_id: str) -> str:
    return json.dumps({"Resources": {
        "Store": {"Type": "AWS::S3::Bucket",
                  "Properties": {"Tags": [{"Key": "sim2real", "Value": CHECK}]}},
        "Door": {"Type": "AWS::S3::AccessPoint",
                 "Properties": {"Bucket": {"Ref": bucket_logical_id}}},
    }})


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _change_set_state(cfn, cs_id: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_id)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set held {desc['Status']!r} for {budget_s}s")
        time.sleep(3)


def _drop_review(cfn, cs_id: str, stack_id: str, budget_s: float = 300.0):
    """A cleanup removing the change set, then its stack; raises unless the stack is deleted."""

    def undo() -> None:
        _change_set_state(cfn, cs_id)
        try:
            cfn.delete_change_set(ChangeSetName=cs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ChangeSetNotFound":
                raise
        cfn.delete_stack(StackName=stack_id)
        deadline = time.monotonic() + budget_s
        while True:
            status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
            if status == "DELETE_COMPLETE":
                return
            if status == "DELETE_FAILED":
                raise AssertionError("stack delete ended 'DELETE_FAILED'")
            if time.monotonic() > deadline:
                raise AssertionError(f"stack still {status!r} after {budget_s}s of deleting")
            time.sleep(5)

    return undo


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChangeSet refuses a template whose AWS::S3::AccessPoint takes its Bucket by Ref to a
    logical id the template never declares, and makes no stack, while the same template
    referring to its declared AWS::S3::Bucket yields an AVAILABLE change set adding both.
    """
    cfn = ctx.client("cloudformation")

    good = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-apref-ok-"),
        ChangeSetName=ctx.unique_name("apref-ok-"),
        ChangeSetType="CREATE",
        TemplateBody=_template("Store"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_review(cfn, good["Id"], good["StackId"]))
    desc = _change_set_state(cfn, good["Id"])
    state = (desc["Status"], desc["ExecutionStatus"])
    assert state == ("CREATE_COMPLETE", "AVAILABLE"), f"the declared Ref's change set is {state!r}"
    adds = sorted((c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
                  for c in desc["Changes"])
    assert adds == [("Door", "Add"), ("Store", "Add")], f"the declared Ref proposes {adds!r}"

    stack_name = ctx.unique_name("sim2real-xsvc-apref-bad-")

    def attempt() -> dict:
        made = cfn.create_change_set(
            StackName=stack_name,
            ChangeSetName=ctx.unique_name("apref-bad-"),
            ChangeSetType="CREATE",
            TemplateBody=_template("Storage"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        # An accepted change set still gets its teardown before the check fails.
        ctx.on_cleanup(_drop_review(cfn, made["Id"], made["StackId"]))
        return made

    got = _refusal(attempt)
    want = ("ValidationError",
            "Template format error: Unresolved resource dependencies [Storage] in the Resources "
            "block of the template")
    assert got == want, f"the undeclared Ref answered {got!r}"

    missing = _refusal(lambda: cfn.describe_stacks(StackName=stack_name))
    assert missing == ("ValidationError", f"Stack with id {stack_name} does not exist"), (
        f"the refused change set's stack name answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
