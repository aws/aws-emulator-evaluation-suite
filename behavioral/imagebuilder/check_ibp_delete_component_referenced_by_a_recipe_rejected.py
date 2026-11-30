"""ibp-delete-component-referenced-by-a-recipe-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-delete-component-referenced-by-a-recipe-rejected"
GROUP = "recipe-references"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteComponent on the build a recipe references is rejected ResourceDependencyException
    with it left ACTIVE; a sibling build of the same component the recipe does not reference
    deletes freely, and the referenced build deletes and stops resolving once the recipe is gone.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    referenced = _component(ctx, name=name)
    sibling = _component(ctx, name=name, data=_DOC.replace("echo install", "echo install-2"))
    recipe = _recipe(ctx, referenced)

    ib.delete_component(componentBuildVersionArn=sibling)
    sibling_gone = _poll(
        lambda: _error_or_ok(lambda: ib.get_component(componentBuildVersionArn=sibling))[0],
        lambda c: c != "OK", timeout_s=60.0, description="unreferenced sibling build gone")
    assert sibling_gone == "ResourceNotFoundException", (
        f"an unreferenced sibling build of the same component: lookup after delete returned "
        f"{sibling_gone!r}")

    code, msg = _error(lambda: ib.delete_component(componentBuildVersionArn=referenced))
    assert code == "ResourceDependencyException", f"delete of a referenced component: {code!r}"
    expected = (
        f"Resource dependency error: The resource ARN '{referenced}' has other resources "
        f"depended on it.")
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"
    state = ib.get_component(componentBuildVersionArn=referenced)["component"]["state"]["status"]
    assert state == "ACTIVE", f"the refused delete left the component {state!r}"

    ib.delete_image_recipe(imageRecipeArn=recipe)
    ib.delete_component(componentBuildVersionArn=referenced)
    gone_code, gone_msg = _poll(
        lambda: _error_or_ok(lambda: ib.get_component(componentBuildVersionArn=referenced)),
        lambda r: r[0] != "OK", timeout_s=60.0, description="referenced build gone")
    assert gone_code == "ResourceNotFoundException", f"deleted component lookup returned {gone_code!r}"
    expected_gone = f"The following required resource 'Component' cannot be found: '{referenced}'."
    assert gone_msg == expected_gone, f"expected message {expected_gone!r}, got {gone_msg!r}"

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


def _parent(ctx) -> str:
    return f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/x.x.x"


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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _error_or_ok(fn) -> tuple[str, str | None]:
    """fn()'s (code, message), or ("OK", None) on success — for polling toward an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "OK", None


def _teardown(fn) -> None:
    """Cleanup: an already-absent resource is fine, any other failure raises."""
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
    ctx.on_cleanup(lambda: _teardown(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    return arn


def _recipe(ctx, component_arn, name=None, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_image_recipe(name=name, semanticVersion=version, parentImage=_parent(ctx),
                                 components=[{"componentArn": component_arn}],
                                 **kw)["imageRecipeArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: ib.delete_image_recipe(imageRecipeArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
