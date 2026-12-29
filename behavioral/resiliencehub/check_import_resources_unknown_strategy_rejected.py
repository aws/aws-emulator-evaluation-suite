"""import-resources-unknown-strategy-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-resources-unknown-strategy-rejected"
GROUP = "resource-import"
SERVICES = ["resiliencehub"]

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "Store": {
            "Type": "AWS::S3::Bucket",
            "Properties": {"Tags": [{"Key": "sim2real", "Value": CHECK}]},
        }
    },
})


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60))


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait until it reads DELETE_COMPLETE, raising on any other end."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _cap(ctx, 300.0)
    while True:
        status = _stack_status(cfn, stack_id)
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() >= deadline:
            raise AssertionError(f"stack teardown ended in {status!r}")
        time.sleep(2)


def _input_source_arns(rh, app_arn: str) -> list:
    arns: list = []
    token = None
    while True:
        page = rh.list_app_input_sources(
            appArn=app_arn, appVersion="draft", **({"nextToken": token} if token else {})
        )
        arns.extend(s.get("sourceArn") for s in page["appInputSources"])
        token = page.get("nextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportResourcesToDraftAppVersion refuses an importStrategy outside AddOnly and ReplaceAll
    without starting an import, and the same import with AddOnly runs to Success from the stack.
    """
    rh = ctx.client("resiliencehub")
    cfn = ctx.client("cloudformation")

    stack_name = ctx.unique_name("sim2real-rhimp-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_TEMPLATE, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _remove_stack(ctx, cfn, s))
    assert re.fullmatch(
        rf"arn:[a-z-]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(stack_name)}/[0-9a-f-]{{36}}",
        stack_id,
    ), f"CreateStack returned a StackId of unexpected shape: {stack_id!r}"

    deadline = time.monotonic() + _cap(ctx, 300.0)
    while True:
        status = _stack_status(cfn, stack_id)
        if not status.endswith("_IN_PROGRESS") or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert status == "CREATE_COMPLETE", f"the source stack ended in {status!r}"

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhimp-app-"), tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(_teardown(
        lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:[a-z-]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/[0-9a-f-]{{36}}",
        app_arn,
    ), f"CreateApp returned an appArn of unexpected shape: {app_arn!r}"

    got = _refusal(lambda: rh.import_resources_to_draft_app_version(
        appArn=app_arn, sourceArns=[stack_id], importStrategy="Merge"
    ))
    want = (
        "ValidationException",
        '[instance value ("Merge") not found in enum (possible values: ["AddOnly","ReplaceAll"])]',
    )
    assert got == want, f"importStrategy 'Merge' was answered {got!r}, expected {want!r}"

    no_import = _refusal(lambda: rh.describe_draft_app_version_resources_import_status(
        appArn=app_arn
    ))
    want_none = ("ResourceNotFoundException", "Resource import request was never made.")
    assert no_import == want_none, (
        f"after the refused import the import status read {no_import!r}, expected {want_none!r}"
    )
    sources = _input_source_arns(rh, app_arn)
    assert sources == [], f"the refused import left input sources {sources!r}, expected none"

    started = rh.import_resources_to_draft_app_version(
        appArn=app_arn, sourceArns=[stack_id], importStrategy="AddOnly"
    )
    assert started["status"] in ("Pending", "InProgress", "Success"), (
        f"the AddOnly import started in status {started['status']!r}"
    )
    assert started["sourceArns"] == [stack_id], (
        f"the AddOnly import echoed sourceArns {started['sourceArns']!r}, expected the stack"
    )

    deadline = time.monotonic() + _cap(ctx, 300.0)
    while True:
        state = rh.describe_draft_app_version_resources_import_status(appArn=app_arn)
        if state["status"] in ("Success", "Failed") or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert state["status"] == "Success", (
        f"the AddOnly import ended in {state['status']!r} ({state.get('errorDetails')!r}), "
        "expected 'Success'"
    )

    sources = _input_source_arns(rh, app_arn)
    assert sources == [stack_id], (
        f"after the AddOnly import the draft lists input sources {sources!r}, expected the stack"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
