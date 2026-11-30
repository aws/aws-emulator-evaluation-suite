"""ec2mr-cfnres-single-resource-detail-adds-metadata."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-single-resource-detail-adds-metadata"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: The singular form is the only one that returns Metadata, and for a resource that declares none
#: the value is the STRING "{}" — not an absent key, not a null, and not an empty dict.
_DETAIL_KEYS = {"StackName", "StackId", "LogicalResourceId", "PhysicalResourceId", "ResourceType",
                "LastUpdatedTimestamp", "ResourceStatus", "Metadata", "DriftInformation"}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeStackResource alone returns Metadata ("{}" if none, else the declared JSON) and spells
    its instant LastUpdatedTimestamp, agreeing with the plural form on shared fields."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-detail-")
    marker = {"purpose": "sim2real-metadata-round-trip"}
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Bare": {"Type": "AWS::SSM::Parameter",
                     "Properties": {"Type": "String", "Value": "bare"}},
            "Annotated": {"Type": "AWS::SSM::Parameter", "Metadata": marker,
                          "Properties": {"Type": "String", "Value": "annotated"}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    bare = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Bare")["StackResourceDetail"]
    annotated = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Annotated")["StackResourceDetail"]

    assert set(bare) == _DETAIL_KEYS, (
        f"StackResourceDetail for 'Bare' carries keys {sorted(bare)!r}, real AWS sends exactly "
        f"{sorted(_DETAIL_KEYS)!r}"
    )
    assert bare["Metadata"] == "{}", (
        f"a resource declaring no Metadata reports {bare['Metadata']!r}; real AWS reports the "
        f"string '{{}}' — an emulator answering None, '' or an empty dict has changed the type a "
        f"caller must json.loads"
    )
    # The metadata that IS declared round-trips as a JSON DOCUMENT, so it is parsed rather than
    # string-compared: key order in the serialisation is not part of the guarantee.
    assert json.loads(annotated["Metadata"]) == marker, (
        f"declared Metadata came back as {annotated['Metadata']!r}, which does not parse to "
        f"{marker!r}"
    )
    assert "Timestamp" not in bare, (
        f"StackResourceDetail carries Timestamp {bare.get('Timestamp')!r}; the singular form spells "
        f"its instant LastUpdatedTimestamp, and only DescribeStackResources uses Timestamp"
    )

    # The singular form agrees with the plural one on every shared field, over the same resource.
    plural = cfn.describe_stack_resources(
        StackName=stack, LogicalResourceId="Annotated")["StackResources"]
    assert len(plural) == 1, f"filtering the plural call by one logical id returned {plural!r}"
    for shared in ("StackName", "StackId", "LogicalResourceId", "PhysicalResourceId",
                   "ResourceType", "ResourceStatus"):
        assert annotated[shared] == plural[0][shared], (
            f"{shared} disagrees between the singular and plural forms: {annotated[shared]!r} vs "
            f"{plural[0][shared]!r}"
        )
    assert "Metadata" not in plural[0], (
        f"the plural DescribeStackResources returned Metadata {plural[0].get('Metadata')!r} for a "
        f"resource that declares some — real AWS returns Metadata only from the singular call, and "
        f"an emulator that adds it here has erased the distinction between the two operations"
    )
    assert annotated["LastUpdatedTimestamp"] == plural[0]["Timestamp"], (
        f"the two spellings disagree: detail.LastUpdatedTimestamp="
        f"{annotated['LastUpdatedTimestamp']!r} vs describe.Timestamp={plural[0]['Timestamp']!r}"
    )


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
