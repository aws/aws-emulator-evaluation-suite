"""workflow-same-version-lists-each-build-version-until-deleted."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workflow-same-version-lists-each-build-version-until-deleted"
GROUP = "workflow-versions"
SERVICES = ["imagebuilder"]


def _document(step: str) -> str:
    """A one-step TEST workflow whose step name tells the two builds apart."""
    return "\n".join([
        "name: holdfortest",
        "description: pauses for an external decision",
        "schemaVersion: 1.0",
        "steps:",
        f"  - name: {step}",
        "    action: WaitForAction",
        "    onFailure: Abort",
        "    timeoutSeconds: 120",
    ])


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _build_versions(ib, version_arn: str) -> dict[str, dict]:
    """Every build version ListWorkflowBuildVersions reports, keyed by ARN, across pages."""
    out: dict[str, dict] = {}
    kwargs = {"workflowVersionArn": version_arn, "maxResults": 1}
    while True:
        page = ib.list_workflow_build_versions(**kwargs)
        for row in page["workflowSummaryList"]:
            out[row["arn"]] = row
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


def _create(ib, name: str, step: str, change: str) -> str:
    return ib.create_workflow(
        name=name,
        semanticVersion="2.4.0",
        description="sim2real build-version listing",
        changeDescription=change,
        type="TEST",
        data=_document(step),
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["workflowBuildVersionArn"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-creating a workflow at the same semantic version mints build 2 beside build 1; the
    build-version listing reports both with their own change notes and drops a deleted build.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-behav-wfbv-")
    version_arn = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:workflow/test/{name}/2.4.0"

    first = _create(ib, name, "FirstHold", "first cut")
    ctx.on_cleanup(_teardown(lambda a=first: ib.delete_workflow(workflowBuildVersionArn=a),
                             "ResourceNotFoundException"))
    second = _create(ib, name, "SecondHold", "second cut")
    ctx.on_cleanup(_teardown(lambda a=second: ib.delete_workflow(workflowBuildVersionArn=a),
                             "ResourceNotFoundException"))

    assert first == f"{version_arn}/1", f"first create minted {first!r}, expected build /1"
    assert second == f"{version_arn}/2", f"second create minted {second!r}, expected build /2"

    listed = _build_versions(ib, version_arn)
    assert set(listed) == {first, second}, (
        f"build versions listed were {sorted(listed)!r}, expected builds /1 and /2"
    )
    notes = {arn: row.get("changeDescription") for arn, row in listed.items()}
    assert notes == {first: "first cut", second: "second cut"}, (
        f"each build should keep its own change note, got {notes!r}"
    )
    for arn, row in listed.items():
        seen = (row.get("name"), row.get("version"), row.get("type"), row.get("owner"))
        assert seen == (name, "2.4.0", "TEST", ctx.account), (
            f"summary for build {arn.rsplit('/', 1)[-1]} carried name/version/type/owner "
            f"{seen[:3]!r} and an owner of {'this' if seen[3] == ctx.account else 'another'} account"
        )

    old = ib.get_workflow(workflowBuildVersionArn=first)["workflow"]
    assert "FirstHold" in old["data"] and "SecondHold" not in old["data"], (
        f"build /1 should still hold its own document, got {old['data']!r}"
    )

    ib.delete_workflow(workflowBuildVersionArn=first)
    left = _build_versions(ib, version_arn)
    assert set(left) == {second}, (
        f"after deleting build /1 the listing held {sorted(left)!r}, expected only build /2"
    )
    got = _refusal(lambda: ib.get_workflow(workflowBuildVersionArn=first))
    want = f"The following required resource 'Workflow' cannot be found: '{first}'."
    assert got == ("ResourceNotFoundException", want), (
        f"reading the deleted build gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
