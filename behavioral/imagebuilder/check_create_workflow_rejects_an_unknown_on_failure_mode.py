"""create-workflow-rejects-an-unknown-on-failure-mode."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-rejects-an-unknown-on-failure-mode"
GROUP = "workflow-documents"
SERVICES = ["imagebuilder"]

_BODY = (
    "name: {label}\n"
    "description: one step workflow\n"
    "schemaVersion: 1.0\n"
    "steps:\n"
    "  - name: OnlyStep\n"
    "    action: WaitForAction\n"
    "    onFailure: {mode}\n"
)
_BOGUS_MODE = "Shrug"


def _gone(undo, *codes):
    """Run a delete; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _listed_versions(ib, wildcard_arn: str) -> list:
    """Semantic versions the wildcard listing reports, over every page."""
    out = []
    token = None
    while True:
        kwargs = {"workflowVersionArn": wildcard_arn}
        if token:
            kwargs["nextToken"] = token
        page = ib.list_workflow_build_versions(**kwargs)
        out.extend(row["version"] for row in page.get("workflowSummaryList", []))
        token = page.get("nextToken")
        if not token:
            return sorted(out)


def _create(ib, name: str, version: str, mode: str):
    return ib.create_workflow(
        name=name,
        semanticVersion=version,
        type="BUILD",
        data=_BODY.format(label=name, mode=mode),
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A workflow step whose onFailure is neither Abort nor Continue is refused at create and leaves
    no build version, while the same document with onFailure Continue is accepted and stored.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-behav-wfmode-").lower()
    base = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:workflow/build/{name}"

    control = _create(ib, name, "1.0.0", "Abort")["workflowBuildVersionArn"]
    ctx.on_cleanup(
        _gone(lambda a=control: ib.delete_workflow(workflowBuildVersionArn=a), "ResourceNotFoundException")
    )
    assert control == f"{base}/1.0.0/1", f"the control build version ARN ends {control[-40:]!r}"

    refused_arn = f"{base}/2.0.0/1"
    # Registered before the call so an over-permissive target cannot leak the build version.
    ctx.on_cleanup(
        _gone(lambda: ib.delete_workflow(workflowBuildVersionArn=refused_arn), "ResourceNotFoundException")
    )
    got = _refusal(lambda: _create(ib, name, "2.0.0", _BOGUS_MODE))
    assert got == (
        "InvalidParameterValueException",
        "The value supplied for parameter 'data' is not valid. YAML parse error: "
        "data.steps[0].onFailure must be one of ['Abort', 'Continue']",
    ), f"a step with onFailure {_BOGUS_MODE!r} was answered {got!r}"

    missing = _refusal(lambda: ib.get_workflow(workflowBuildVersionArn=refused_arn))
    assert missing == (
        "ResourceNotFoundException",
        f"The following required resource 'Workflow' cannot be found: '{refused_arn}'.",
    ), f"the refused version read back as {missing!r}"
    listed = _listed_versions(ib, f"{base}/x.x.x")
    assert listed == ["1.0.0"], f"after the refusal the build versions listed are {listed!r}"

    neighbour = _create(ib, name, "2.0.0", "Continue")["workflowBuildVersionArn"]
    assert neighbour == refused_arn, f"the corrected document minted ...{neighbour[-40:]!r}"
    stored = ib.get_workflow(workflowBuildVersionArn=neighbour)["workflow"]
    assert "onFailure: Continue" in stored["data"], f"the accepted build stores {stored['data']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
