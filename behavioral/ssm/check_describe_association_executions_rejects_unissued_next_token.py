"""describe-association-executions-rejects-unissued-next-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-association-executions-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["ssm"]

_FORGED = "sim2real-association-cursor-never-issued"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _document() -> str:
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints a fixed line.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "say",
                       "inputs": {"runCommand": ["echo ready"]}}],
    })


def _drop_document(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


def _drop_association(ssm, association_id: str) -> None:
    try:
        ssm.delete_association(AssociationId=association_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AssociationDoesNotExist":
            raise


def _executions(ssm, association_id: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"AssociationId": association_id}
    for _ in range(10):
        page = ssm.describe_association_executions(**kwargs)
        ids.extend(e["ExecutionId"] for e in page["AssociationExecutions"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"execution history still paging after 10 pages: {len(ids)} ids")


def _wait_executions(ssm, association_id: str, count: int, budget_s: float) -> list[str]:
    deadline = time.monotonic() + budget_s
    while True:
        ids = _executions(ssm, association_id)
        if len(ids) >= count:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(ids)} association execution(s) after {budget_s:.0f}s, "
                                 f"expected {count}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An association's execution history lists its create-time run on one page,
    and a NextToken the service never issued is refused with InvalidNextToken.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAssociationExecutions.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-assocpage-")
    tag_key = ctx.unique_name("sim2real-assocpage-target-")

    ssm.create_document(Name=doc, Content=_document(), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=doc: _drop_document(ssm, n))

    # The target tag key is unique to this run, so no instance matches and nothing runs.
    association_id = ssm.create_association(
        Name=doc, AssociationName=doc,
        Targets=[{"Key": f"tag:{tag_key}", "Values": ["none"]}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AssociationDescription"]["AssociationId"]
    ctx.on_cleanup(lambda a=association_id: _drop_association(ssm, a))

    every = _wait_executions(ssm, association_id, 1, 180)
    assert len(every) == 1, f"one create-time run listed {len(every)} executions, expected 1"
    page = ssm.describe_association_executions(AssociationId=association_id, MaxResults=1)
    listed = [(e["AssociationId"] == association_id, e["ExecutionId"] in every)
              for e in page["AssociationExecutions"]]
    assert listed == [(True, True)] and not page.get("NextToken"), (
        f"a one-entry page of one execution held {listed!r} "
        f"with NextToken present={bool(page.get('NextToken'))}"
    )

    got = _refusal(lambda: ssm.describe_association_executions(
        AssociationId=association_id, MaxResults=1, NextToken=_FORGED))
    # This operation sends InvalidNextToken with an empty message.
    assert got == ("InvalidNextToken", ""), (
        f"an unissued NextToken gave {got!r}"
    )

    after = _executions(ssm, association_id)
    assert set(every) <= set(after), (
        f"after the refusal {len(set(every) - set(after))} earlier execution(s) were missing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
