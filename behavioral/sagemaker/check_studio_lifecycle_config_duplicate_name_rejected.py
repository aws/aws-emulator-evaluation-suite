"""studio-lifecycle-config-duplicate-name-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "studio-lifecycle-config-duplicate-name-rejected"
GROUP = "studio-lifecycle-config"
SERVICES = ["sagemaker"]


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check, quoting the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _remover(sm, name: str):
    def undo() -> None:
        try:
            sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateStudioLifecycleConfig under a name already taken is refused with ResourceInUse
    and leaves the first script in place, while the same request under a fresh name succeeds.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-slcu-")
    original = base64.b64encode(b"#!/bin/bash\necho original\n").decode()
    replacement = base64.b64encode(b"#!/bin/bash\necho replacement\n").decode()
    tag = [{"Key": "sim2real", "Value": CHECK}]

    arn = sm.create_studio_lifecycle_config(
        StudioLifecycleConfigName=name, StudioLifecycleConfigContent=original,
        StudioLifecycleConfigAppType="JupyterLab", Tags=tag,
    )["StudioLifecycleConfigArn"]
    ctx.on_cleanup(_remover(sm, name))
    assert arn.startswith("arn:aws") and arn.endswith(f":studio-lifecycle-config/{name}"), (
        f"Create returned an ARN of unexpected shape: {arn!r}"
    )

    code, msg = _refusal(
        lambda: sm.create_studio_lifecycle_config(
            StudioLifecycleConfigName=name, StudioLifecycleConfigContent=replacement,
            StudioLifecycleConfigAppType="JupyterLab", Tags=tag,
        )
    )
    assert code == "ResourceInUse", f"a duplicate name gave {code!r}: {msg!r}"
    assert msg == "The ID or Name specified is already in use.", f"a duplicate name said {msg!r}"

    kept = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name)
    assert kept["StudioLifecycleConfigContent"] == original, (
        f"the refused create replaced the script with {kept['StudioLifecycleConfigContent']!r}"
    )

    fresh = ctx.unique_name("sim2real-slcu-")
    fresh_arn = sm.create_studio_lifecycle_config(
        StudioLifecycleConfigName=fresh, StudioLifecycleConfigContent=replacement,
        StudioLifecycleConfigAppType="JupyterLab", Tags=tag,
    )["StudioLifecycleConfigArn"]
    ctx.on_cleanup(_remover(sm, fresh))
    assert fresh_arn.endswith(f":studio-lifecycle-config/{fresh}"), (
        f"the control create returned an ARN of unexpected shape: {fresh_arn!r}"
    )
    got = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=fresh)
    assert got["StudioLifecycleConfigContent"] == replacement, f"the control holds {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
