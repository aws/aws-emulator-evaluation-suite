"""network-insights-path-without-destination-takes-its-filter-destination-address."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-insights-path-without-destination-takes-its-filter-destination-address"
GROUP = "reachability-analyzer"
SERVICES = ["ec2"]

_TARGET_ADDRESS = "172.31.0.10"


def _refused(call):
    """The (code, message) pair a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_gone(undo, *gone_codes):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _tagging(kind, label):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                            {"Key": "Name", "Value": label}]}]


def _paths_from(ec2, eni_id):
    """Every network insights path whose source is ``eni_id``, across pages."""
    found = []
    pages = ec2.get_paginator("describe_network_insights_paths").paginate(
        Filters=[{"Name": "source", "Values": [eni_id]}]
    )
    for page in pages:
        found.extend(page["NetworkInsightsPaths"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A path that omits Destination is accepted when FilterAtSource names a DestinationAddress
    and reads back with that address and no destination; naming neither is refused
    MissingParameter and creates nothing.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nipath-")
    subnet_id = ctx.network().subnet_ids[0]

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, Description=label,
        TagSpecifications=_tagging("network-interface", label),
    )["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_quietly_gone(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                                 "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{17}", eni_id), f"CreateNetworkInterface gave {eni_id!r}"

    code, message = _refused(lambda: ec2.create_network_insights_path(
        Source=eni_id, Protocol="tcp", ClientToken=str(uuid.uuid4()),
        TagSpecifications=_tagging("network-insights-path", label),
    ))
    assert (code, message) == (
        "MissingParameter",
        "The request must include either the Destination parameter or the "
        "FilterAtSource.DestinationAddress parameter. Add the required parameter and retry the request.",
    ), f"a path naming no destination at all answered {(code, message)!r}"
    assert _paths_from(ec2, eni_id) == [], "the refused create left a path behind"

    created = ec2.create_network_insights_path(
        Source=eni_id, Protocol="tcp", ClientToken=str(uuid.uuid4()),
        FilterAtSource={"DestinationAddress": _TARGET_ADDRESS,
                        "DestinationPortRange": {"FromPort": 443, "ToPort": 443}},
        TagSpecifications=_tagging("network-insights-path", label),
    )["NetworkInsightsPath"]
    path_id = created["NetworkInsightsPathId"]
    ctx.on_cleanup(_quietly_gone(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=path_id),
        "InvalidNetworkInsightsPathId.NotFound"))
    assert re.fullmatch(r"nip-[0-9a-f]{17}", path_id), f"the path id has shape {path_id!r}"

    listed = _paths_from(ec2, eni_id)
    assert [p["NetworkInsightsPathId"] for p in listed] == [path_id], (
        f"paths from the interface are {[p['NetworkInsightsPathId'] for p in listed]!r}"
    )
    path = listed[0]
    assert "Destination" not in path and "DestinationArn" not in path, (
        f"the path reads back with a destination: {path.get('Destination')!r}"
    )
    assert path["Source"] == eni_id, f"the path's source reads {path['Source']!r}"
    assert path["FilterAtSource"]["DestinationAddress"] == _TARGET_ADDRESS, (
        f"FilterAtSource reads back as {path.get('FilterAtSource')!r}"
    )
    assert path["FilterAtSource"]["DestinationPortRange"] == {"FromPort": 443, "ToPort": 443}, (
        f"the filter's port range reads back as {path['FilterAtSource'].get('DestinationPortRange')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
