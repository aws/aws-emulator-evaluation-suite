"""create-threat-model-without-inputs-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-threat-model-without-inputs-rejected"
GROUP = "validation"
SERVICES = ["securityagent"]

_NOTES = "# Ledger service\n\nA private API records transfers between accounts in a single table.\n"
_REFUSAL = "At least one of scopeDocs, assets.sourceCode, or assets.integratedRepositories must be provided"


def _undo(fn, *gone: str):
    """Cleanup wrapper: the named codes mean the resource is already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateThreatModel to be refused, but it returned {result!r}")


def _listed_models(sa, space_id: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"agentSpaceId": space_id}
    for _ in range(20):
        page = sa.list_threat_models(**kwargs)
        ids.extend(m["threatModelId"] for m in page.get("threatModelSummaries", []))
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListThreatModels kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateThreatModel with no scope document, source code or repository is refused with a
    ValidationException naming the three inputs, and creates nothing, while the same request with
    an uploaded design document as its scope succeeds.
    """
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tmv-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "securityagent.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))

    space_id = sa.create_agent_space(
        name=name, awsResources={"iamRoles": [role_arn]}, tags={"sim2real": CHECK}
    )["agentSpaceId"]
    ctx.on_cleanup(_undo(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    artifact_id = sa.add_artifact(
        agentSpaceId=space_id, artifactContent=_NOTES.encode(), artifactType="MD", fileName="ledger.md"
    )["artifactId"]
    ctx.on_cleanup(_undo(
        lambda: sa.delete_artifact(agentSpaceId=space_id, artifactId=artifact_id), "ResourceNotFoundException"
    ))

    request = {
        "agentSpaceId": space_id,
        "title": f"{name}-ledger",
        "description": "transfer ledger",
        "serviceRole": role_arn,
    }

    # Positive control: the legal neighbour, one scope document added. Retried only while IAM
    # has not yet made the new role assumable.
    control = None
    delay = 2.0
    for attempt in range(8):
        try:
            control = sa.create_threat_model(scopeDocs=[{"artifactId": artifact_id}], **request)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and err.get("Message", "").startswith(
                "Failed to validate service role"
            )
            if not propagating or attempt == 7 or ctx.time_left() < 120:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    assert control is not None, "CreateThreatModel with a scope document never succeeded"
    control_id = control["threatModelId"]
    ctx.on_cleanup(_undo(
        lambda: sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[control_id]),
        "ResourceNotFoundException",
    ))
    assert [d.get("artifactId") for d in control["scopeDocs"]] == [artifact_id], (
        f"control model scopeDocs were {control.get('scopeDocs')!r}"
    )

    got = _refusal(lambda: sa.create_threat_model(**request))
    assert got == ("ValidationException", _REFUSAL), f"a model with no inputs was refused with {got!r}"

    listed = _listed_models(sa, space_id)
    assert listed == [control_id], (
        f"the agent space lists {listed!r}; expected only the control model {control_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
