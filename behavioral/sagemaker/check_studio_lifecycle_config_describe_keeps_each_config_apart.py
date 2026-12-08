"""studio-lifecycle-config-describe-keeps-each-config-apart."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "studio-lifecycle-config-describe-keeps-each-config-apart"
GROUP = "studio-lifecycle-config"
SERVICES = ["sagemaker"]


def _encode(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _remover(sm, name: str):
    """A cleanup that deletes ``name`` and treats only ResourceNotFound as already deleted."""

    def undo() -> None:
        try:
            sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Describe returns each configuration's own name, ARN, app type and script, and its
    timestamps stay fixed across reads because a Studio lifecycle configuration is immutable.
    """
    sm = ctx.client("sagemaker")
    specs = {
        "CodeEditor": ctx.unique_name("sim2real-slcc-ce-"),
        "KernelGateway": ctx.unique_name("sim2real-slcc-kg-"),
    }
    scripts = {
        "CodeEditor": "#!/bin/bash\necho editor-start\n",
        "KernelGateway": "#!/bin/bash\nmkdir -p /tmp/kernel-start\necho kernel-start\n",
    }
    arns = {}
    for app_type, name in specs.items():
        resp = sm.create_studio_lifecycle_config(
            StudioLifecycleConfigName=name,
            StudioLifecycleConfigContent=_encode(scripts[app_type]),
            StudioLifecycleConfigAppType=app_type,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_remover(sm, name))
        arns[app_type] = resp["StudioLifecycleConfigArn"]
        assert arns[app_type].startswith("arn:aws") and arns[app_type].endswith(
            f":studio-lifecycle-config/{name}"
        ), f"Create for {app_type} returned an ARN of unexpected shape: {arns[app_type]!r}"

    for app_type, name in specs.items():
        got = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name)
        assert got["StudioLifecycleConfigName"] == name, (
            f"Describe of {name!r} returned name {got['StudioLifecycleConfigName']!r}"
        )
        assert got["StudioLifecycleConfigArn"] == arns[app_type], (
            f"Describe of {name!r} returned ARN {got['StudioLifecycleConfigArn']!r}"
        )
        assert got["StudioLifecycleConfigAppType"] == app_type, (
            f"Describe of {name!r} returned app type {got['StudioLifecycleConfigAppType']!r}"
        )
        script = base64.b64decode(got["StudioLifecycleConfigContent"]).decode()
        assert script == scripts[app_type], f"Describe of {name!r} returned script {script!r}"
        assert got["LastModifiedTime"] >= got["CreationTime"], (
            f"LastModifiedTime {got['LastModifiedTime']!r} precedes CreationTime {got['CreationTime']!r}"
        )
        again = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name)
        stamps = (again["CreationTime"], again["LastModifiedTime"])
        assert stamps == (got["CreationTime"], got["LastModifiedTime"]), (
            f"a repeat Describe of {name!r} moved the timestamps to {stamps!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
