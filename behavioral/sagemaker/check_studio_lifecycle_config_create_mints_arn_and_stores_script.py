"""studio-lifecycle-config-create-mints-arn-and-stores-script."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "studio-lifecycle-config-create-mints-arn-and-stores-script"
GROUP = "studio-lifecycle-config"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:([a-z0-9-]+):(\d{12}):studio-lifecycle-config/(.+)$")


def _drop_if_present(sm, name: str):
    """Delete the lifecycle configuration; only ResourceNotFound counts as already gone."""

    def undo() -> None:
        try:
            sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating a Studio lifecycle configuration returns an ARN in this account and Region naming it,
    and the script, app type and tags it was created with read back unchanged under that ARN.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-slcc-new-")
    script = "#!/bin/bash\nset -eu\nprintf 'lifecycle step ran\\n'\n"
    content = base64.b64encode(script.encode()).decode()
    marker = ctx.unique_name("mark-")

    created = sm.create_studio_lifecycle_config(
        StudioLifecycleConfigName=name,
        StudioLifecycleConfigContent=content,
        StudioLifecycleConfigAppType="JupyterLab",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "marker", "Value": marker}],
    )
    ctx.on_cleanup(_drop_if_present(sm, name))

    arn = created["StudioLifecycleConfigArn"]
    m = _ARN.match(arn)
    assert m, f"StudioLifecycleConfigArn does not have the studio-lifecycle-config ARN shape: {arn!r}"
    assert m.group(1) == ctx.region, f"ARN Region is {m.group(1)!r}, expected {ctx.region!r}"
    caller = ctx.client("sts").get_caller_identity()["Account"]
    assert m.group(2) == caller, "ARN account is not the caller's account"
    assert m.group(3) == name, f"ARN resource part is {m.group(3)!r}, expected the name {name!r}"

    got = sm.describe_studio_lifecycle_config(StudioLifecycleConfigName=name)
    assert got["StudioLifecycleConfigArn"] == arn, (
        f"Describe returned ARN {got['StudioLifecycleConfigArn']!r}, not the one Create returned"
    )
    assert got["StudioLifecycleConfigContent"] == content, (
        f"stored content {got['StudioLifecycleConfigContent']!r} differs from {content!r}"
    )
    decoded = base64.b64decode(got["StudioLifecycleConfigContent"]).decode()
    assert decoded == script, f"stored script decodes to {decoded!r}, expected {script!r}"
    assert got["StudioLifecycleConfigAppType"] == "JupyterLab", (
        f"app type read back as {got['StudioLifecycleConfigAppType']!r}"
    )

    tag_pages = sm.get_paginator("list_tags").paginate(ResourceArn=arn)
    tag_map = {t["Key"]: t["Value"] for page in tag_pages for t in page["Tags"]}
    assert tag_map.get("marker") == marker, f"tags on the new configuration were {tag_map!r}"
    assert tag_map.get("sim2real") == CHECK, f"tags on the new configuration were {tag_map!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
