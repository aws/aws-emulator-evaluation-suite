"""workflow-build-versions-track-each-semantic-version-until-deleted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workflow-build-versions-track-each-semantic-version-until-deleted"
GROUP = "workflow-versions"
SERVICES = ["imagebuilder"]

_DOC = (
    "name: {label}\n"
    "description: {label} holds for a signal\n"
    "schemaVersion: 1.0\n"
    "steps:\n"
    "  - name: {step}\n"
    "    action: WaitForAction\n"
    "    onFailure: Abort\n"
)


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


def _versions(ib, wildcard_arn: str) -> dict:
    """Build version ARN -> semantic version, over every page of the listing."""
    found: dict = {}
    token = None
    while True:
        kwargs = {"workflowVersionArn": wildcard_arn, "maxResults": 25}
        if token:
            kwargs["nextToken"] = token
        page = ib.list_workflow_build_versions(**kwargs)
        for row in page.get("workflowSummaryList", []):
            found[row["arn"]] = row["version"]
        token = page.get("nextToken")
        if not token:
            return found


def _until(read, want, budget_s: float):
    """Poll ``read()`` until it equals ``want``; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f}s the listing still read {got!r}, wanted {want!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two semantic versions of one workflow each list a build version and keep their own document;
    deleting one drops it from the wildcard listing and its read is then not found.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-behav-wfver-").lower()
    made = {}
    for version, step in (("1.0.0", "FirstHold"), ("1.1.0", "SecondHold")):
        arn = ib.create_workflow(
            name=name,
            semanticVersion=version,
            type="BUILD",
            data=_DOC.format(label=name, step=step),
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )["workflowBuildVersionArn"]
        ctx.on_cleanup(
            _gone(lambda a=arn: ib.delete_workflow(workflowBuildVersionArn=a), "ResourceNotFoundException")
        )
        made[version] = (arn, step)

    for version, (arn, _) in made.items():
        assert arn.endswith(f":workflow/build/{name}/{version}/1"), (
            f"version {version} minted build version ARN of an unexpected form: ...{arn[-60:]!r}"
        )

    wildcard = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:workflow/build/{name}/x.x.x"
    both = {arn: version for version, (arn, _) in made.items()}
    listed = _until(lambda: _versions(ib, wildcard), both, budget_s=60)
    assert set(listed.values()) == {"1.0.0", "1.1.0"}, f"wildcard listing reported {sorted(listed.values())!r}"

    for version, (arn, step) in made.items():
        wf = ib.get_workflow(workflowBuildVersionArn=arn)["workflow"]
        assert wf["version"] == version, f"GetWorkflow on the {version} build returned version {wf['version']!r}"
        assert f"name: {step}" in wf["data"], (
            f"the {version} build did not keep its own document; it holds {wf['data']!r}"
        )

    old_arn = made["1.0.0"][0]
    ib.delete_workflow(workflowBuildVersionArn=old_arn)
    remaining = {made["1.1.0"][0]: "1.1.0"}
    _until(lambda: _versions(ib, wildcard), remaining, budget_s=60)

    got = _refusal(lambda: ib.get_workflow(workflowBuildVersionArn=old_arn))
    assert got == (
        "ResourceNotFoundException",
        f"The following required resource 'Workflow' cannot be found: '{old_arn}'.",
    ), f"reading the deleted build version answered {got!r}"

    kept = ib.get_workflow(workflowBuildVersionArn=made["1.1.0"][0])["workflow"]
    assert kept["version"] == "1.1.0", f"the surviving build reads version {kept['version']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
