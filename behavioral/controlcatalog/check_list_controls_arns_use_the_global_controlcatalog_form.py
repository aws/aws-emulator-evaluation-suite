"""list-controls-arns-use-the-global-controlcatalog-form."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "list-controls-arns-use-the-global-controlcatalog-form"
GROUP = "representation"
SERVICES = ["controlcatalog"]

_CONTROL_ID = re.compile(r"[0-9a-zA-Z_\-]+")


def _partition(region: str) -> str:
    """The ARN partition that serves ``region``."""
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every ListControls ARN is arn:<partition>:controlcatalog:::control/<id>, with no Region or
    account even from a regional endpoint, and GetControl on a listed ARN returns that same ARN.

    Reference: https://docs.aws.amazon.com/controlcatalog/latest/APIReference/API_ListControls.html
    """
    cc = ctx.client("controlcatalog")
    partition = _partition(ctx.region)

    arns: list = []
    for page in cc.get_paginator("list_controls").paginate(MaxResults=100):
        arns.extend(s["Arn"] for s in page["Controls"])
        assert (ctx.time_left() or 900.0) > 20, "ran out of time paging ListControls"
    assert arns, "ListControls returned no controls"
    assert len(arns) == len(set(arns)), f"{len(arns) - len(set(arns))} ARNs were listed twice"

    malformed = []
    control_ids = set()
    for arn in arns:
        fields = arn.split(":", 5)
        resource = fields[5] if len(fields) == 6 else ""
        kind, _, control_id = resource.partition("/")
        if (
            fields[:5] != ["arn", partition, "controlcatalog", "", ""]
            or kind != "control"
            or not _CONTROL_ID.fullmatch(control_id)
        ):
            malformed.append(arn)
        control_ids.add(control_id)
    assert not malformed, (
        f"{len(malformed)} ARNs are not arn:{partition}:controlcatalog:::control/<id>, "
        f"first {malformed[:3]!r}"
    )
    assert len(control_ids) == len(arns), "two listed ARNs share a control id"

    for arn in (min(arns), max(arns)):
        detail = cc.get_control(ControlArn=arn)
        assert detail["Arn"] == arn, f"GetControl({arn!r}) returned Arn {detail['Arn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
