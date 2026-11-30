"""replicate-to-ssm-document-rejected-when-the-document-name-is-taken."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replicate-to-ssm-document-rejected-when-the-document-name-is-taken"
GROUP = "deployment-strategy"
SERVICES = ["appconfig", "ssm"]

_DOC_BUDGET_S = 60.0
_COMMAND = {
    "schemaVersion": "2.2",
    "description": "Prints a fixed line.",
    "mainSteps": [
        {"action": "aws:runShellScript", "name": "say", "inputs": {"runCommand": ["echo held"]}}
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_strategy(appconfig, **params) -> dict:
    """CreateDeploymentStrategy, retried with backoff only on the SSM throttle it relays."""
    for attempt in range(6):
        try:
            return appconfig.create_deployment_strategy(**params)
        except ClientError as exc:
            relayed = "Error Code: ThrottlingException" in exc.response["Error"]["Message"]
            if not relayed or attempt == 5:
                raise
        time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx) -> float:
    left = ctx.time_left()
    return _DOC_BUDGET_S if left is None else min(_DOC_BUDGET_S, max(5.0, left - 30.0))


def _document_type(ctx, ssm, name: str, want: str | None) -> str | None:
    """Poll DescribeDocument until the document's type is ``want`` (None: the document is gone)."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        try:
            got = ssm.describe_document(Name=name)["Document"]["DocumentType"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise
            got = None
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"document {name!r} has type {got!r}, waited for {want!r}")
        time.sleep(2)


def _strategies_named(appconfig, name: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for page in appconfig.get_paginator("list_deployment_strategies").paginate():
        for item in page["Items"]:
            if item["Name"] == name:
                found[item["Id"]] = item.get("ReplicateTo", "NONE")
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReplicateTo SSM_DOCUMENT is refused when an SSM document already holds the strategy's name:
    no strategy is made and the document is untouched; once the name is free the call succeeds.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_CreateDeploymentStrategy.html
    """
    appconfig = ctx.client("appconfig")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-ds-")
    params = dict(Name=name, DeploymentDurationInMinutes=0, GrowthFactor=100.0, FinalBakeTimeInMinutes=0,
                  Tags={"sim2real": CHECK})

    ssm.create_document(Name=name, DocumentType="Command", DocumentFormat="JSON",
                        Content=json.dumps(_COMMAND), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    _document_type(ctx, ssm, name, "Command")

    local = _create_strategy(appconfig, ReplicateTo="NONE", **params)
    local_id = local["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=local_id),
        "ResourceNotFoundException",
    ))
    assert local["Name"] == name, f"the NONE strategy was saved as {local['Name']!r}"

    code, message = _refusal(
        lambda: _create_strategy(appconfig, ReplicateTo="SSM_DOCUMENT", **params)
    )
    message = re.sub(r"Request ID: [^;]*;", "Request ID: <request-id>;", message)
    assert (code, message) == (
        "BadRequestException",
        f"Document with same name {name} already exists (Service: AWSSimpleSystemsManagement; "
        "Status Code: 400; Error Code: DocumentAlreadyExists; Request ID: <request-id>; Proxy: null)",
    ), f"replicating onto a taken document name answered {(code, message)!r}"

    named = _strategies_named(appconfig, name)
    assert named == {local_id: "NONE"}, (
        f"strategies named after the document after the refusal: {sorted(named.values())!r}, "
        "expected only the NONE strategy"
    )
    held = ssm.describe_document(Name=name)["Document"]
    content = json.loads(ssm.get_document(Name=name)["Content"])
    assert (held["DocumentType"], held["LatestVersion"], content) == ("Command", "1", _COMMAND), (
        f"the existing document changed: type {held['DocumentType']!r}, "
        f"latest version {held['LatestVersion']!r}, content {content!r}"
    )

    ssm.delete_document(Name=name)
    _document_type(ctx, ssm, name, None)
    made = _create_strategy(appconfig, ReplicateTo="SSM_DOCUMENT", **params)
    made_id = made["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=made_id),
        "ResourceNotFoundException",
    ))
    assert made["ReplicateTo"] == "SSM_DOCUMENT", f"retried strategy ReplicateTo {made['ReplicateTo']!r}"
    assert _document_type(ctx, ssm, name, "DeploymentStrategy") == "DeploymentStrategy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
