"""create-bundle-with-invalid-branch-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bundle-with-invalid-branch-name-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "guardrailSettings"
_BAD_BRANCH = "2024release"
_GOOD_BRANCH = "release2024"


def _gone_ok(undo):
    """Cleanup wrapper: a bundle that is already gone is fine, any other failure raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return run_undo


def _refused_create(ctx, client, **request):
    """(code, message, status) of a create expected to fail; an accepted create is deleted, then raises."""
    try:
        made = client.create_configuration_bundle(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    ctx.on_cleanup(
        _gone_ok(lambda bid=made["bundleId"]: client.delete_configuration_bundle(bundleId=bid))
    )
    raise AssertionError(f"expected the create to be refused, but it returned {made!r}")


def _names_listed(client):
    """Every bundle name in the listing; bundle ids embed a random suffix, so no lookup by name exists.

    Bounded at 50 pages of 100, far above the number of bundles an account holds in practice."""
    names = set()
    token = None
    for _ in range(50):
        kwargs = {"nextToken": token} if token else {}
        page = client.list_configuration_bundles(maxResults=100, **kwargs)
        names.update(b["bundleName"] for b in page["bundles"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("bundle listing still paging after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationBundle with a branchName starting with a digit is refused with HTTP 400
    ValidationException and creates nothing; the same request on a letter-first branch succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-create.html
    """
    client = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("bundle_branchchk_")
    request = {
        "bundleName": name,
        "components": {_COMPONENT: {"configuration": {"blockedTopics": ["none"]}}},
        "commitMessage": "guardrail baseline",
    }

    code, message, status = _refused_create(
        ctx, client, branchName=_BAD_BRANCH, **request
    )
    assert (code, status) == ("ValidationException", 400), (
        f"expected ValidationException with HTTP 400 for branchName {_BAD_BRANCH!r}, "
        f"got {code!r} with {status!r}"
    )
    expected = (
        "1 validation error detected: Value at 'branchName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9_/-]{0,127}"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    assert name not in _names_listed(client), (
        "expected the refused create to leave no bundle under its name, but the listing shows one"
    )

    accepted = client.create_configuration_bundle(
        branchName=_GOOD_BRANCH, **request
    )
    bundle_id = accepted["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=bundle_id: client.delete_configuration_bundle(bundleId=bid)))

    version = client.get_configuration_bundle_version(
        bundleId=bundle_id, versionId=accepted["versionId"]
    )
    assert version["bundleName"] == name, (
        f"expected the accepted bundle under the refused request's name, got {version['bundleName']!r}"
    )
    branch = version["lineageMetadata"]["branchName"]
    assert branch == _GOOD_BRANCH, f"expected the version on {_GOOD_BRANCH!r}, got {branch!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
