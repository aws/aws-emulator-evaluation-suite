"""update-bundle-with-stale-parent-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-bundle-with-stale-parent-rejected"
GROUP = "lineage"
SERVICES = ["bedrock-agentcore-control"]

COMPONENT = "sim2realPlanner"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _version_ids(client, bundle_id: str) -> set[str]:
    found: set[str] = set()
    kwargs = {"bundleId": bundle_id}
    while True:
        page = client.list_configuration_bundle_versions(**kwargs)
        found.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _steps(client, bundle_id: str, version_id: str):
    version = client.get_configuration_bundle_version(bundleId=bundle_id, versionId=version_id)
    return version["components"][COMPONENT]["configuration"]["max_steps"], version["lineageMetadata"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update whose parentVersionIds names a version that is no longer the latest on mainline
    is refused with ConflictException and adds no version; naming the latest one succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-update.html
    """
    agentcore = ctx.client("bedrock-agentcore-control")

    created = agentcore.create_configuration_bundle(
        bundleName=ctx.unique_name("sim2realsp"),
        components={COMPONENT: {"configuration": {"max_steps": 4}}},
        commitMessage="four planning steps",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: agentcore.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    first = created["versionId"]

    second = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[first],
        components={COMPONENT: {"configuration": {"max_steps": 6}}},
        commitMessage="six planning steps",
    )["versionId"]
    steps, lineage = _steps(agentcore, bundle_id, second)
    assert steps == 6, f"expected the second version to hold max_steps 6, got {steps!r}"
    assert lineage.get("parentVersionIds") == [first], (
        f"expected the second version's parents to be exactly the first version, "
        f"got {len(lineage.get('parentVersionIds') or [])} parent ids"
    )
    assert lineage.get("branchName") == "mainline", (
        f"expected an update without branchName to land on 'mainline', got {lineage.get('branchName')!r}"
    )

    code, message = _refusal(
        lambda: agentcore.update_configuration_bundle(
            bundleId=bundle_id,
            parentVersionIds=[first],
            components={COMPONENT: {"configuration": {"max_steps": 9}}},
            commitMessage="nine planning steps from a stale parent",
        )
    )
    # The message names the head and the given parent by id; mask both so the template is fixed.
    template = "First parent must be latest version on branch 'mainline'. Expected: <head>, got: <parent>"
    shaped = (code, message.replace(second, "<head>").replace(first, "<parent>"))
    assert shaped == ("ConflictException", template), (
        "expected an update from a parent that is no longer the mainline head to answer "
        "ConflictException naming the mainline head as expected and the stale parent as given, "
        f"got code {code!r} (message matches: {shaped[1] == template})"
    )

    after_refusal = _version_ids(agentcore, bundle_id)
    assert after_refusal == {first, second}, (
        f"expected the refused update to add no version, got {len(after_refusal)} versions"
    )
    head = agentcore.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    head_steps = head["components"][COMPONENT]["configuration"]["max_steps"]
    assert (head["versionId"] == second, head_steps) == (True, 6), (
        f"expected mainline to stay at the second version with max_steps 6, got max_steps "
        f"{head_steps!r} (head is second: {head['versionId'] == second})"
    )

    third = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[second],
        components={COMPONENT: {"configuration": {"max_steps": 9}}},
        commitMessage="nine planning steps from the head",
    )["versionId"]
    steps, lineage = _steps(agentcore, bundle_id, third)
    assert steps == 9, f"expected the third version to hold max_steps 9, got {steps!r}"
    assert lineage.get("parentVersionIds") == [second], (
        f"expected the third version's parents to be exactly the second version, "
        f"got {len(lineage.get('parentVersionIds') or [])} parent ids "
        f"(names first: {first in (lineage.get('parentVersionIds') or [])})"
    )
    new_head = agentcore.get_configuration_bundle(bundleId=bundle_id)
    assert new_head["versionId"] == third, (
        "expected mainline's head to move to the version committed from the latest parent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
