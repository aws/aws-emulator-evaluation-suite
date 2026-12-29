"""sar-change-set-missing-required-parameter-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sar-change-set-missing-required-parameter-rejected"
GROUP = "deploy-sar-changeset"
SERVICES = ["cloudformation", "serverlessrepo"]

_VERSION = "0.4.2"
_COLOR_DEFAULT = "teal"
_OWNER_VALUE = "platform-team"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TEMPLATE = f"""AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Parameters:
  Owner:
    Type: String
  Color:
    Type: String
    Default: {_COLOR_DEFAULT}
Resources:
  Anchor:
    Type: AWS::CloudFormation::WaitConditionHandle
"""


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stack_id(cfn, name: str):
    """The id of the live stack called ``name``, or None when CloudFormation has none."""
    try:
        return cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationError" and err["Message"] == f"Stack with id {name} does not exist":
            return None
        raise


def _delete_stack_named(cfn, name: str) -> None:
    """Delete the stack called ``name`` if it exists, waiting for DELETE_COMPLETE."""
    stack_id = _stack_id(cfn, name)
    if stack_id is None:
        return
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 300.0
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended {status!r}")
        time.sleep(2)


def _arn_prefix(ctx, service: str) -> str:
    """The pattern of an ARN's partition, service, Region and account for this run."""
    return rf"arn:[^:]+:{service}:{re.escape(ctx.region)}:{ctx.account}:"


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set that omits a template parameter with no Default is refused with
    BadRequestException and creates no stack; supplying that one parameter is accepted.

    Reference: https://docs.aws.amazon.com/serverlessrepo/latest/devguide/applications-applicationid-changesets.html
    """
    sar = ctx.client("serverlessrepo")
    cfn = ctx.client("cloudformation")

    app_name = ctx.unique_name("sim2real-xsvc-sarreq-")
    app_id = sar.create_application(
        Name=app_name,
        Author="sim2real-checks",
        Description="application with a parameter that has no default",
        SemanticVersion=_VERSION,
        TemplateBody=_TEMPLATE,
    )["ApplicationId"]
    ctx.on_cleanup(_teardown(lambda: sar.delete_application(ApplicationId=app_id),
                             "NotFoundException"))
    assert re.fullmatch(rf"{_arn_prefix(ctx, 'serverlessrepo')}applications/{re.escape(app_name)}",
                        app_id), f"the application was created with id {app_id!r}"

    requested = ctx.unique_name("sim2real-xsvc-sarreq-")
    stack_name = f"serverlessrepo-{requested}"
    # Registered before either change set: an unexpected acceptance creates this stack too.
    ctx.on_cleanup(lambda: _delete_stack_named(cfn, stack_name))

    code, message = _refusal(lambda: sar.create_cloud_formation_change_set(
        ApplicationId=app_id, SemanticVersion=_VERSION, StackName=requested,
        ParameterOverrides=[{"Name": "Color", "Value": "amber"}],
    ))
    marker = "Request ID: "
    request_id = message.split(marker, 1)[1].split(";", 1)[0] if marker in message else ""
    assert str(uuid.UUID(request_id)) == request_id, (
        f"the refusal's message carries no request id: {message!r}"
    )
    expected = ("BadRequestException",
                "Parameters: [Owner] must have values (Service: AmazonCloudFormation; Status "
                f"Code: 400; Error Code: ValidationError; Request ID: {request_id}; Proxy: null)")
    assert (code, message) == expected, f"the change set without Owner was refused with {(code, message)!r}"
    assert _stack_id(cfn, stack_name) is None, (
        f"the refused change set still created stack {stack_name!r}"
    )

    # The control: the identical request with the required parameter supplied.
    planned = sar.create_cloud_formation_change_set(
        ApplicationId=app_id, SemanticVersion=_VERSION, StackName=requested,
        ParameterOverrides=[{"Name": "Color", "Value": "amber"},
                            {"Name": "Owner", "Value": _OWNER_VALUE}],
    )
    stack_id, change_set_id = planned["StackId"], planned["ChangeSetId"]
    assert re.fullmatch(rf"{_arn_prefix(ctx, 'cloudformation')}stack/{re.escape(stack_name)}/"
                        rf"{_UUID}", stack_id), f"the accepted change set targets stack {stack_id!r}"
    assert re.fullmatch(rf"{_arn_prefix(ctx, 'cloudformation')}changeSet/[A-Za-z][-A-Za-z0-9]*/"
                        rf"{_UUID}", change_set_id), f"the change set has id {change_set_id!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 60)))
    plan = cfn.describe_change_set(ChangeSetName=change_set_id)
    while plan["Status"] in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
        assert time.monotonic() < deadline, f"change set still {plan['Status']!r} at the deadline"
        time.sleep(2)
        plan = cfn.describe_change_set(ChangeSetName=change_set_id)
    assert plan["Status"] == "CREATE_COMPLETE", f"the control change set ended {plan['Status']!r}"
    # The same absence read now sees the stack the accepted change set reserves.
    seen = _stack_id(cfn, stack_name)
    assert seen == stack_id, f"after the accepted change set, stack {stack_name!r} reads as {seen!r}"
    params = {p["ParameterKey"]: p["ParameterValue"] for p in plan["Parameters"]}
    assert params == {"Owner": _OWNER_VALUE, "Color": "amber"}, (
        f"the control change set carries parameters {params!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
