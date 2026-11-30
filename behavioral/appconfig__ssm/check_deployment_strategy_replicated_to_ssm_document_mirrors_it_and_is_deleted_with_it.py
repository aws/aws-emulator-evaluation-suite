"""deployment-strategy-replicated-to-ssm-document-mirrors-it-and-is-deleted-with-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-strategy-replicated-to-ssm-document-mirrors-it-and-is-deleted-with-it"
GROUP = "deployment-strategy"
SERVICES = ["appconfig", "ssm"]

_DOC_BUDGET_S = 60.0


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


def _wait_for_document(ctx, ssm, name: str) -> dict:
    """The document's description once SSM serves it, polled within the budget."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        try:
            return ssm.describe_document(Name=name)["Document"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no SSM document named {name!r} appeared for the strategy")
        time.sleep(2)


def _wait_for_absence(ctx, ssm, name: str) -> tuple[str, str]:
    """The refusal DescribeDocument gives once the document is gone, polled within the budget."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        try:
            ssm.describe_document(Name=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"SSM document {name!r} still served after its strategy was deleted")
        time.sleep(2)


def _own_strategy_documents(ssm) -> set[str]:
    names: set[str] = set()
    pages = ssm.get_paginator("list_documents").paginate(
        Filters=[
            {"Key": "Owner", "Values": ["Self"]},
            {"Key": "DocumentType", "Values": ["DeploymentStrategy"]},
        ]
    )
    for page in pages:
        names.update(d["Name"] for d in page["DocumentIdentifiers"])
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A strategy saved with ReplicateTo SSM_DOCUMENT becomes an SSM DeploymentStrategy document
    holding its parameters, a NONE twin gets none, and deleting the strategy deletes its document.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_CreateDeploymentStrategy.html
    """
    appconfig = ctx.client("appconfig")
    ssm = ctx.client("ssm")
    replicated = ctx.unique_name("sim2real-xsvc-ds-")
    local_only = ctx.unique_name("sim2real-xsvc-ds-")

    twin = _create_strategy(
        appconfig, Name=local_only, DeploymentDurationInMinutes=1, GrowthFactor=10.0, GrowthType="EXPONENTIAL",
        FinalBakeTimeInMinutes=2, ReplicateTo="NONE", Tags={"sim2real": CHECK},
    )
    twin_id = twin["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=twin_id),
        "ResourceNotFoundException",
    ))

    made = _create_strategy(
        appconfig, Name=replicated, DeploymentDurationInMinutes=1, GrowthFactor=10.0, GrowthType="EXPONENTIAL",
        FinalBakeTimeInMinutes=2, ReplicateTo="SSM_DOCUMENT", Tags={"sim2real": CHECK},
    )
    strategy_id = made["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
        "ResourceNotFoundException",
    ))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=replicated), "InvalidDocument"))
    assert made["ReplicateTo"] == "SSM_DOCUMENT", f"strategy ReplicateTo is {made['ReplicateTo']!r}"

    doc = _wait_for_document(ctx, ssm, replicated)
    seen = (doc["DocumentType"], doc["Owner"], doc["DocumentFormat"], doc["LatestVersion"], doc["Status"])
    assert seen == ("DeploymentStrategy", ctx.account, "JSON", "1", "Active"), (
        f"replicated document (type, owner is caller, format, latest version, status) was "
        f"{(seen[0], seen[1] == ctx.account, *seen[2:])!r}"
    )
    content = json.loads(ssm.get_document(Name=replicated)["Content"])
    expected = {
        "schemaVersion": "1.0",
        "deploymentDurationInMinutes": 1,
        "growthFactor": 10.0,
        "finalBakeTimeInMinutes": 2,
        "growthType": "EXPONENTIAL",
    }
    assert content == expected, f"replicated document content was {content!r}, expected {expected!r}"

    got = _refusal(lambda: ssm.describe_document(Name=local_only))
    assert got == ("InvalidDocument", f"Document with name {local_only} does not exist."), (
        f"a strategy saved with ReplicateTo NONE answered DescribeDocument with {got!r}"
    )
    listed = _own_strategy_documents(ssm)
    assert replicated in listed and local_only not in listed, (
        f"ListDocuments of own DeploymentStrategy documents: replicated listed={replicated in listed}, "
        f"NONE twin listed={local_only in listed}"
    )

    appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id)
    gone = _wait_for_absence(ctx, ssm, replicated)
    assert gone == ("InvalidDocument", f"Document with name {replicated} does not exist."), (
        f"after the strategy was deleted DescribeDocument answered {gone!r}"
    )
    got = _refusal(lambda: appconfig.get_deployment_strategy(DeploymentStrategyId=strategy_id))
    assert got == (
        "ResourceNotFoundException", f"DeploymentStrategy with Id {strategy_id} could not be found."
    ), f"reading the deleted strategy answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
