"""create-configuration-bundle-created-by-without-name-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-bundle-created-by-without-name-rejected"
GROUP = "configuration-bundles"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "authorshipComponent"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bundle_names(control) -> set[str]:
    names: set[str] = set()
    token = None
    for _ in range(50):
        kwargs = {"nextToken": token} if token else {}
        resp = control.list_configuration_bundles(**kwargs)
        names.update(b["bundleName"] for b in resp.get("bundles", []))
        token = resp.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListConfigurationBundles did not finish paging within 50 pages")


def _versions_by_creator(control, bundle_id: str, creator: str) -> list[str]:
    resp = control.list_configuration_bundle_versions(
        bundleId=bundle_id, maxResults=100, filter={"createdByName": creator})
    return [v["versionId"] for v in resp["versions"]]


def _settle(read, ok, *, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok`` holds for its value, returning that value; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the read still held {len(value)} item(s), not the expected ones, after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateConfigurationBundle refuses a createdBy that carries an arn but no name and creates
    nothing; the same create with only a name succeeds, and a name with an arn is kept on the version.
    """
    control = ctx.client("bedrock-agentcore-control")
    unvalidated = ctx.client("bedrock-agentcore-control", config=Config(parameter_validation=False))
    bundle_name = ctx.unique_name("sim2real_cb_").replace("-", "_")
    base = {
        "bundleName": bundle_name,
        "components": {_COMPONENT: {"configuration": {"revision": "first"}}},
        "commitMessage": "initial",
        "tags": {"sim2real": CHECK},
    }
    source_arn = f"arn:aws:iam::{ctx.account}:role/{bundle_name}"

    refused = _refusal(lambda: unvalidated.create_configuration_bundle(
        **base, createdBy={"arn": source_arn}))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value at 'createdBy.name' failed to satisfy "
        "constraint: Member must not be null",
    ), f"a createdBy with no name was answered {refused!r}"
    assert bundle_name not in _bundle_names(control), (
        "the refused create left a bundle under its name in ListConfigurationBundles"
    )

    created = control.create_configuration_bundle(**base, createdBy={"name": "user"})
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_configuration_bundle(bundleId=bundle_id),
        "ResourceNotFoundException",
    ))
    _settle(lambda: _bundle_names(control), lambda names: bundle_name in names)
    first = control.get_configuration_bundle_version(
        bundleId=bundle_id, versionId=created["versionId"])
    first_by = first["lineageMetadata"]["createdBy"]
    assert first_by == {"name": "user"}, (
        f"a name-only createdBy was stored as {first_by!r}, expected {{'name': 'user'}}"
    )

    second = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"revision": "second"}}},
        parentVersionIds=[created["versionId"]],
        commitMessage="tuned",
        createdBy={"name": "optimization-job", "arn": source_arn},
    )
    second_by = control.get_configuration_bundle_version(
        bundleId=bundle_id, versionId=second["versionId"])["lineageMetadata"]["createdBy"]
    assert second_by.get("name") == "optimization-job", (
        f"the second version's createdBy name is {second_by.get('name')!r}"
    )
    assert second_by.get("arn") == source_arn, (
        f"the second version's createdBy arn is {'present but different' if second_by.get('arn') else 'absent'}"
    )

    by_user = _settle(lambda: _versions_by_creator(control, bundle_id, "user"),
                      lambda ids: ids == [created["versionId"]])
    by_job = _settle(lambda: _versions_by_creator(control, bundle_id, "optimization-job"),
                     lambda ids: ids == [second["versionId"]])
    assert by_user == [created["versionId"]], (
        f"filter createdByName=user listed {len(by_user)} versions, expected only the first"
    )
    assert by_job == [second["versionId"]], (
        f"filter createdByName=optimization-job listed {len(by_job)} versions, expected only the second"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
