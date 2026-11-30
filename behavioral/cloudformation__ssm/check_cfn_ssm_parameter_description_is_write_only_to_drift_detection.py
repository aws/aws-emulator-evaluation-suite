"""cfn-ssm-parameter-description-is-write-only-to-drift-detection."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-ssm-parameter-description-is-write-only-to-drift-detection"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

#: Upper bound on one stack operation's poll; a small parameter stack settles in well under it.
_STACK_DEADLINE_S = 600.0
#: Bounds a read-after-write poll only; a consistent target answers on the first read.
_POLL_ATTEMPTS = 10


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


def _body(param: str, value: str, description: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Setting": {
                    "Type": "AWS::SSM::Parameter",
                    "Properties": {
                        "Name": param,
                        "Type": "String",
                        "Value": value,
                        "Description": description,
                        "Tags": {"sim2real": CHECK},
                    },
                }
            },
        }
    )


def _settle(cfn, stack_id: str) -> str:
    """The stack's status once it leaves every in-progress state; raises past the deadline."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    delay = 2.0
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_DEADLINE_S}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _description(ssm, param: str) -> str | None:
    rows = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [param]}]
    )["Parameters"]
    assert len(rows) == 1, f"DescribeParameters matched {len(rows)} rows for the stack's parameter"
    return rows[0].get("Description")


def _until(read, want, what: str):
    got = None
    for attempt in range(_POLL_ATTEMPTS):
        got = read()
        if got == want:
            return got
        time.sleep(min(2**attempt * 0.5, 8))
    raise AssertionError(f"{what} never became {want!r}; last read {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A templated SSM parameter Description reaches SSM but is write-only to CloudFormation: drift
    detection omits it and stays IN_SYNC after it changes out of band, yet flags a changed Value.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-parameter.html
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-cfnwo-")
    param = f"/{ctx.unique_name('sim2real-cfnwo-')}/mode"
    templated = "Rollout mode for the checkout service"

    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=_body(param, "steady", templated),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda: _delete_stack(cfn, stack_id), "ValidationError"))
    created = _settle(cfn, stack_id)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"

    _until(lambda: _description(ssm, param), templated, "the SSM Description after create")

    baseline = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Setting")
    drift = baseline["StackResourceDrift"]
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"a freshly created parameter reads as {drift['StackResourceDriftStatus']!r}"
    )
    actual = json.loads(drift["ActualProperties"])
    assert "Description" not in actual, (
        f"the resource read returned write-only Description: {sorted(actual)!r}"
    )
    assert actual.get("Value") == "steady", f"the resource read has Value {actual.get('Value')!r}"

    out_of_band = "Changed outside the stack"
    ssm.put_parameter(Name=param, Value="steady", Description=out_of_band, Overwrite=True)
    _until(lambda: _description(ssm, param), out_of_band, "the out-of-band Description")

    after_desc = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Setting")
    status = after_desc["StackResourceDrift"]["StackResourceDriftStatus"]
    assert status == "IN_SYNC", f"a Description-only out-of-band change reads as {status!r}"

    ssm.put_parameter(Name=param, Value="paused", Overwrite=True)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))
    diffs: list = []
    for attempt in range(_POLL_ATTEMPTS):
        value_drift = cfn.detect_stack_resource_drift(
            StackName=stack_id, LogicalResourceId="Setting"
        )["StackResourceDrift"]
        if value_drift["StackResourceDriftStatus"] == "MODIFIED":
            diffs = value_drift["PropertyDifferences"]
            break
        time.sleep(min(2**attempt * 0.5, 8))
    else:
        raise AssertionError(
            f"an out-of-band Value change never read as MODIFIED; last {value_drift!r}"
        )
    seen = [(d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"]) for d in diffs]
    assert seen == [("/Value", "steady", "paused", "NOT_EQUAL")], (
        f"drift differences were {seen!r}, expected only the Value change"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
