"""ec2mr-cfnres-deleted-stack-rejected-by-name-but-resolves-by-stackid."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-deleted-stack-rejected-by-name-but-resolves-by-stackid"
GROUP = "negative-classes"
SERVICES = ["cloudformation"]

#: A deleted stack is still readable BY ITS FULL STACK ID and unreachable by name, so the poll below
#: has to wait for DELETE_COMPLETE via the id. Declared as a seconds constant because
#: behavioral_validate._declared_deadline_s reads it: a value over 300 lifts this suite's
#: re-validation ceiling, which a delete-and-observe check genuinely needs.
_DELETE_DEADLINE_S = 420


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DELETE_COMPLETE a stack is unreachable BY NAME — ValidationError on both plural reads —
    while the same stack still resolves, and still reports its deleted resources, BY FULL STACK ID;
    a second delete_stack on it is a clean 200 no-op."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-del-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "deleted"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    created = cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    stack_id = created["StackId"]
    status = _await(cfn, stack_id, lambda s: "IN_PROGRESS" not in s)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    # POSITIVE CONTROL, before: both handles resolve and agree.
    before_name = _logical(cfn.list_stack_resources(StackName=stack)["StackResourceSummaries"])
    before_id = _logical(cfn.list_stack_resources(StackName=stack_id)["StackResourceSummaries"])
    assert before_name == before_id == ["Param", "Queue"], (
        f"before the delete, by name {before_name!r} and by id {before_id!r}"
    )

    cfn.delete_stack(StackName=stack)
    gone = _await(cfn, stack_id, lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
                  timeout_s=float(_DELETE_DEADLINE_S))
    assert gone == "DELETE_COMPLETE", f"the stack reached {gone!r}, not DELETE_COMPLETE"

    # The rejection, by NAME, on both plural reads. This is the assertion a lifecycle's destroy phase
    # rests on, and it holds only for the name form.
    for op, call in (
        ("describe_stack_resources", lambda: cfn.describe_stack_resources(StackName=stack)),
        ("list_stack_resources", lambda: cfn.list_stack_resources(StackName=stack)),
    ):
        code, status_code, message = _error(call)
        assert code == "ValidationError", (
            f"{op} still answered for the deleted stack name {stack!r} with {code!r}; real AWS "
            f"raises ValidationError, and that IS what 'the stack was destroyed' means"
        )
        assert status_code == 400, f"{op} answered HTTP {status_code} for a deleted stack, not 400"
        assert f"Stack with id {stack} does not exist" == message, (
            f"{op}'s message was {message!r}"
        )

    # And the asymmetry: the FULL STACK ID keeps working, and still lists the deleted resources.
    after_id = _logical(cfn.list_stack_resources(StackName=stack_id)["StackResourceSummaries"])
    assert after_id == ["Param", "Queue"], (
        f"reading the deleted stack by its id listed {after_id!r}; real AWS keeps a deleted stack "
        f"readable by full id and still reports its resources"
    )
    statuses = {r["LogicalResourceId"]: r["ResourceStatus"]
                for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]}
    assert statuses == {"Param": "DELETE_COMPLETE", "Queue": "DELETE_COMPLETE"}, (
        f"the deleted stack's resources report {statuses!r}, expected every one DELETE_COMPLETE"
    )
    assert cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] \
        == "DELETE_COMPLETE", "describe_stacks by id must still report the deleted stack"
    assert "DeletionTime" in cfn.describe_stacks(StackName=stack_id)["Stacks"][0], (
        "a deleted stack carries a DeletionTime; real AWS adds the key only once it is deleted"
    )

    # A second destroy is a clean no-op, not an error — the other half of the destroy guarantee.
    second = cfn.delete_stack(StackName=stack_id)
    assert second["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a second delete_stack on an already-deleted stack answered "
        f"{second['ResponseMetadata']['HTTPStatusCode']}; real AWS answers 200"
    )
    assert cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] \
        == "DELETE_COMPLETE", "the second delete must not move the stack out of DELETE_COMPLETE"


def _logical(rows: list[dict]) -> list[str]:
    return sorted(r["LogicalResourceId"] for r in rows)


def _error(fn) -> tuple[str, int, str]:
    """(code, http status, message). RAISES on unexpected success."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Message"])
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _await(cfn, handle: str, predicate, timeout_s: float = 240.0) -> str:
    """Poll describe_stacks on a handle that survives deletion (the full stack id)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = cfn.describe_stacks(StackName=handle)["Stacks"][0]["StackStatus"]
        if predicate(last):
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {handle!r} never satisfied the wait within {timeout_s}s; last "
                         f"status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
