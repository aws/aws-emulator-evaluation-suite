"""change-set-access-point-bucket-over-255-characters-passes-validation."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-access-point-bucket-over-255-characters-passes-validation"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_CHANGE_SET_DONE = ("CREATE_COMPLETE", "FAILED")
_STACK_GONE = ("DELETE_COMPLETE", "DELETE_FAILED")


def _body(bucket: str) -> str:
    return json.dumps({"Resources": {"Point": {
        "Type": "AWS::S3::AccessPoint", "Properties": {"Bucket": bucket}}}})


def _settled(cfn, cs_id: str, budget_s: float = 240.0) -> dict:
    """DescribeChangeSet, with property values, once the change set is no longer pending."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_id, IncludePropertyValues=True)
        if desc["Status"] in _CHANGE_SET_DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s}s")
        time.sleep(3)


def _discard(cfn, cs_id: str, stack_id: str, budget_s: float = 300.0):
    """A cleanup deleting the change set, then its stack, raising unless the stack ends deleted."""

    def undo() -> None:
        _settled(cfn, cs_id)
        try:
            cfn.delete_change_set(ChangeSetName=cs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ChangeSetNotFound":
                raise
        cfn.delete_stack(StackName=stack_id)
        deadline = time.monotonic() + budget_s
        while True:
            status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
            if status in _STACK_GONE:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"stack still {status!r} after {budget_s}s of deleting")
            time.sleep(5)
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")

    return undo


def _validation_errors(cfn, cs_id: str) -> list:
    rows: list = []
    kwargs = {"ChangeSetName": cs_id}
    while True:
        page = cfn.describe_events(**kwargs)
        rows += [(e.get("LogicalResourceId"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]


def _propose(ctx, cfn, bucket: str) -> tuple:
    """Create an unexecuted CREATE change set for one access point; (change set id, stack id)."""
    made = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-apbkt-"),
        ChangeSetName=ctx.unique_name("apbkt-"),
        ChangeSetType="CREATE",
        TemplateBody=_body(bucket),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_discard(cfn, made["Id"], made["StackId"]))
    return made["Id"], made["StackId"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CREATE change set whose AWS::S3::AccessPoint Bucket is 256 characters, one past the
    type schema's maxLength, validates like one at exactly 255: both reach CREATE_COMPLETE and
    AVAILABLE with no validation error, and the proposed Add carries the name unaltered.
    """
    cfn = ctx.client("cloudformation")

    for length in (255, 256):
        bucket = ("bkt" * 90)[:length]
        cs_id, stack_id = _propose(ctx, cfn, bucket)
        desc = _settled(cfn, cs_id)
        outcome = (desc["Status"], desc["ExecutionStatus"])
        assert outcome == ("CREATE_COMPLETE", "AVAILABLE"), (
            f"a {length}-character Bucket left the change set {outcome!r}: "
            f"{desc.get('StatusReason')!r}"
        )
        errors = _validation_errors(cfn, cs_id)
        assert errors == [], f"a {length}-character Bucket raised validation errors {errors!r}"

        changes = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
                    c["ResourceChange"]["ResourceType"]) for c in desc["Changes"]]
        assert changes == [("Add", "Point", "AWS::S3::AccessPoint")], (
            f"the change set proposes {changes!r}"
        )
        after = json.loads(desc["Changes"][0]["ResourceChange"]["AfterContext"])
        proposed = after["Properties"]["Bucket"]
        assert proposed == bucket, (
            f"the proposed Bucket is {len(proposed)} characters, expected the {length} sent"
        )

        stored = cfn.get_template(StackName=stack_id, ChangeSetName=cs_id,
                                  TemplateStage="Original")["TemplateBody"]
        stored = json.loads(stored) if isinstance(stored, str) else stored
        kept = stored["Resources"]["Point"]["Properties"]["Bucket"]
        assert kept == bucket, f"the stored template's Bucket is {len(kept)} characters, not {length}"

        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        assert status == "REVIEW_IN_PROGRESS", f"the unexecuted change set left its stack {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
