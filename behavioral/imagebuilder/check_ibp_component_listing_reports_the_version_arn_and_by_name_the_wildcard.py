"""ibp-component-listing-reports-the-version-arn-and-by-name-the-wildcard."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-component-listing-reports-the-version-arn-and-by-name-the-wildcard"
GROUP = "component-listing"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListComponents(owner=Self) filtered by name reports the component's VERSION ARN (no build
    suffix), not the build ARN CreateComponent returned; with byName=true it reports the x.x.x
    wildcard ARN instead, since one component has three ARN forms derived from stored state.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    arn = _component(ctx, name=name)
    flt = [{"name": "name", "values": [name]}]
    # Measured: the listing lags the create by ~10 s, so poll to non-empty.
    listed = _poll(lambda: ib.list_components(owner="Self", filters=flt)["componentVersionList"],
                   lambda v: len(v) > 0, timeout_s=90.0, interval_s=3.0,
                   description=f"{name} listed")
    assert [c["arn"] for c in listed] == [arn.rsplit("/", 1)[0]], (
        f"ListComponents reported {[c['arn'] for c in listed]!r}, expected the version ARN of "
        f"{arn!r}")
    assert listed[0]["version"] == "1.0.0", f"listed version {listed[0]['version']!r}"
    by_name = ib.list_components(owner="Self", byName=True, filters=flt)["componentVersionList"]
    assert [c["arn"] for c in by_name] == [arn.rsplit("/", 2)[0] + "/x.x.x"], (
        f"byName listing reported {[c['arn'] for c in by_name]!r}")

#: A minimal valid component document with a build and a validate phase.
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); return the result, raise AssertionError at deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _ignore_not_found(fn):
    """Teardown wrapper: a component already deleted reads as not-found; anything else raises."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return go


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(_ignore_not_found(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
