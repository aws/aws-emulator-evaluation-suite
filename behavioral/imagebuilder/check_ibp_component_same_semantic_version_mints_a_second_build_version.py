"""ibp-component-same-semantic-version-mints-a-second-build-version."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-component-same-semantic-version-mints-a-second-build-version"
GROUP = "component-build-versions"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second CreateComponent under an existing name and semantic version mints build version 2
    without overwriting build 1: the version ARN resolves to the newest build and
    ListComponentBuildVersions lists both — unlike image recipes, which reject the duplicate."""
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    second_doc = _DOC.replace("echo install", "echo install-second")
    first = _component(ctx, name=name)
    second = _component(ctx, name=name, data=second_doc)
    assert first.endswith("/1.0.0/1"), f"first build ARN {first!r}"
    assert second.endswith("/1.0.0/2"), (
        f"a second create of {name}/1.0.0 returned {second!r}, expected build 2")
    version_arn = first.rsplit("/", 1)[0]
    latest = ib.get_component(componentBuildVersionArn=version_arn)["component"]
    assert latest["arn"] == second, (
        f"the version ARN resolved to {latest['arn']!r}, expected the newest build {second!r}")
    assert latest["data"] == second_doc, f"version ARN returned document {latest['data']!r}"
    old = ib.get_component(componentBuildVersionArn=first)["component"]
    assert old["data"] == _DOC, f"build 1 was overwritten: {old['data']!r}"
    builds = ib.list_component_build_versions(
        componentVersionArn=version_arn)["componentSummaryList"]
    assert sorted(b["arn"] for b in builds) == sorted([first, second]), (
        f"ListComponentBuildVersions returned {[b['arn'] for b in builds]!r}")

#: A minimal valid component document, shaped like the task's install-awscli-v2 component.
_DOC = (
    "name: install-awscli-v2\n"
    "description: Installs AWS CLI version 2 on Amazon Linux 2\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: InstallAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo install\n"
    "  - name: validate\n"
    "    steps:\n"
    "      - name: ValidateAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo validate\n"
)


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine, anything else must raise."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
