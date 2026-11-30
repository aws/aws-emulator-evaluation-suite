"""cfn-ssm-same-template-update-after-out-of-band-description-change-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-ssm-same-template-update-after-out-of-band-description-change-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

#: Upper bound on one stack operation's poll; a small parameter stack settles in well under it.
_STACK_DEADLINE_S = 600.0
#: Bounds a read-after-write poll only; a consistent target answers on the first read.
_POLL_ATTEMPTS = 10
_NO_UPDATES = ("ValidationError", "No updates are to be performed.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _template(param: str, description: str) -> str:
    resource = {
        "Type": "AWS::SSM::Parameter",
        "Properties": {
            "Name": param,
            "Type": "String",
            "Value": "4",
            "Description": description,
            "Tags": {"sim2real": CHECK},
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Limit": resource}})


def _wait_terminal(cfn, stack_id: str) -> dict:
    """The stack once no operation is in progress on it; raises past the deadline."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    pause = 2.0
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} at the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _wait_terminal(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _ssm_description(ssm, param: str) -> str | None:
    rows = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [param]}]
    )["Parameters"]
    assert len(rows) == 1, f"DescribeParameters matched {len(rows)} rows for the stack's parameter"
    return rows[0].get("Description")


def _converges(ssm, param: str, want: str, what: str) -> None:
    got = None
    for attempt in range(_POLL_ATTEMPTS):
        got = _ssm_description(ssm, param)
        if got == want:
            return
        time.sleep(min(2**attempt * 0.5, 8))
    raise AssertionError(f"{what}: SSM Description never became {want!r}; last read {got!r}")


def _update(cfn, stack_id: str, body: str) -> str:
    cfn.update_stack(StackName=stack_id, TemplateBody=body)
    return _wait_terminal(cfn, stack_id)["StackStatus"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Because a parameter's Description is write-only, resubmitting the unchanged template after
    an out-of-band Description edit is refused as no update and leaves the edit; a new one applies.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-parameter.html
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    param = f"/{ctx.unique_name('sim2real-cfnnoupd-')}/retries"

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-cfnnoupd-"),
        TemplateBody=_template(param, "first wording"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda: _remove_stack(cfn, stack_id), "ValidationError"))
    created = _wait_terminal(cfn, stack_id)["StackStatus"]
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    _converges(ssm, param, "first wording", "after create")

    second = _template(param, "second wording")
    status = _update(cfn, stack_id, second)
    assert status == "UPDATE_COMPLETE", f"a Description-only template update ended {status!r}"
    _converges(ssm, param, "second wording", "after the template update")
    updated_at = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["LastUpdatedTime"]

    ssm.put_parameter(Name=param, Value="4", Description="edited by hand", Overwrite=True)
    _converges(ssm, param, "edited by hand", "after the out-of-band edit")

    got = _refusal(lambda: cfn.update_stack(StackName=stack_id, TemplateBody=second))
    assert got == _NO_UPDATES, f"resubmitting the same template answered {got!r}"

    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"the refused update moved the stack to {stack['StackStatus']!r}"
    )
    assert stack["LastUpdatedTime"] == updated_at, "the refused update stamped a new update time"
    kept = _ssm_description(ssm, param)
    assert kept == "edited by hand", f"the refused update rewrote the Description to {kept!r}"

    status = _update(cfn, stack_id, _template(param, "third wording"))
    assert status == "UPDATE_COMPLETE", f"a template with a new Description ended {status!r}"
    _converges(ssm, param, "third wording", "after the changed template")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
