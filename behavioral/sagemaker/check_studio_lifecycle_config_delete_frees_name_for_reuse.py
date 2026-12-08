"""studio-lifecycle-config-delete-frees-name-for-reuse."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "studio-lifecycle-config-delete-frees-name-for-reuse"
GROUP = "studio-lifecycle-config"
SERVICES = ["sagemaker"]

_CONFIG_ARN = re.compile(r"arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:studio-lifecycle-config/[A-Za-z0-9-]+")
_GONE_HEAD = "LifecycleConfig ["
_GONE_TAIL = "] does not exist."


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


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a Studio lifecycle configuration makes it unreadable and a second delete refused
    with ResourceNotFound, and the freed name can then be created again with new content.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-slcd-")
    first = base64.b64encode(b"#!/bin/bash\necho first\n").decode()
    second = base64.b64encode(b"#!/bin/bash\necho second\n").decode()

    arn = sm.create_studio_lifecycle_config(
        StudioLifecycleConfigName=name,
        StudioLifecycleConfigContent=first,
        StudioLifecycleConfigAppType="CodeEditor",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StudioLifecycleConfigArn"]
    ctx.on_cleanup(_remover(sm, name))
    assert arn.startswith("arn:aws") and arn.endswith(f":studio-lifecycle-config/{name}"), (
        f"Create returned an ARN of unexpected shape: {arn!r}"
    )
    before = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name)
    assert before["StudioLifecycleConfigContent"] == first, f"live read returned {before!r}"

    deleted = sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=name)
    extra = sorted(k for k in deleted if k != "ResponseMetadata")
    assert extra == [], f"DeleteStudioLifecycleConfig returned members {extra!r}, expected none"

    code, msg = _refusal(lambda: sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name))
    assert code == "ResourceNotFound", f"Describe after delete gave {code!r}: {msg!r}"
    assert msg.startswith(_GONE_HEAD) and msg.endswith(_GONE_TAIL), f"Describe after delete said {msg!r}"
    named = msg[len(_GONE_HEAD) : -len(_GONE_TAIL)]
    assert _CONFIG_ARN.fullmatch(named) and named.endswith(f"/{name}"), (
        f"Describe after delete named {len(named)} characters that are not this configuration's ARN"
    )

    code, msg = _refusal(lambda: sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=name))
    assert code == "ResourceNotFound", f"a second delete gave {code!r}: {msg!r}"
    assert msg.startswith(_GONE_HEAD) and msg.endswith(_GONE_TAIL), f"a second delete said {msg!r}"
    named = msg[len(_GONE_HEAD) : -len(_GONE_TAIL)]
    assert _CONFIG_ARN.fullmatch(named) and named.endswith(f"/{name}"), (
        f"a second delete named {len(named)} characters that are not this configuration's ARN"
    )

    again = sm.create_studio_lifecycle_config(
        StudioLifecycleConfigName=name,
        StudioLifecycleConfigContent=second,
        StudioLifecycleConfigAppType="CodeEditor",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StudioLifecycleConfigArn"]
    assert again == arn, "re-creating under the freed name returned a different ARN"
    reread = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name)
    assert reread["StudioLifecycleConfigContent"] == second, (
        f"the re-created configuration holds {reread['StudioLifecycleConfigContent']!r}, not the new script"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
