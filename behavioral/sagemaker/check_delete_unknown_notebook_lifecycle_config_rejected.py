"""delete-unknown-notebook-lifecycle-config-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-unknown-notebook-lifecycle-config-rejected'
GROUP = 'notebook-lifecycle-config'
SERVICES = ['sagemaker']


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _exists(sm, name: str) -> bool:
    try:
        sm.describe_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationException":
            return False
        raise
    return True


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a lifecycle config name that was never created is refused and removes nothing:
    the created config whose name it extends still describes, and deleting that one succeeds.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-nblc-keep-")
    unknown = f"{name}-x"
    script = base64.b64encode(b"#!/bin/bash\necho kept\n").decode()

    arn = sm.create_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=name, OnStart=[{"Content": script}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["NotebookInstanceLifecycleConfigArn"]
    ctx.on_cleanup(lambda: _exists(sm, name) and sm.delete_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=name))
    assert re.match(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:notebook-instance-lifecycle-config/", arn) \
        and arn.endswith(f"/{name}"), f"create returned ARN {arn!r}"

    code, message = _error(lambda: sm.delete_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=unknown))
    assert code == "ValidationException" and message.startswith("Unable to describe ") and message.endswith(" does not exist.)"), (
        f"deleting a never-created config answered {code!r} with a message not naming it as nonexistent"
    )
    assert not _exists(sm, unknown), "the refused name describes as if it had been created"

    kept = sm.describe_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    assert kept.get("OnStart") == [{"Content": script}], (
        f"the created config reads back {kept.get('OnStart')!r} after the refused delete"
    )

    sm.delete_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    assert not _exists(sm, name), "the created config still describes after its own delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
