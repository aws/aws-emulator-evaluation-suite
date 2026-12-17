"""created-table-appears-as-lineage-node-fed-by-its-location."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "created-table-appears-as-lineage-node-fed-by-its-location"
GROUP = "lineage"
SERVICES = ["glue"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _node_when_recorded(ctx, glue, identifier: str) -> dict:
    """GetLineageNode for ``identifier`` once lineage recording has caught up with the create."""
    left = ctx.time_left()
    budget = 240.0 if left is None else max(20.0, left - 60.0)
    deadline = time.monotonic() + budget
    while True:
        try:
            return glue.get_lineage_node(Identifier=identifier)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no lineage node for the created table within {budget:.0f}s")
        time.sleep(2)


def _forms(node: dict) -> dict:
    return {f["TypeName"]: json.loads(f["Content"]) for f in node.get("FormsOutput", [])}


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating a catalog table records a dataset lineage node keyed by the table ARN with its columns
    and a CREATE form, fed by a glue_manual job node from the dataset node of its S3 location.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-lineage-crawlers-mv.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-behav-glue-lng-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    database = ctx.unique_name("sim2real_behav_glue_lng_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "sim2real lineage"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    columns = [{"Name": "shipment_id", "Type": "string"}, {"Name": "weight_kg", "Type": "double"}]
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "shipments", "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": columns, "Location": f"s3://{bucket}/shipments/"},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="shipments"),
                             "EntityNotFoundException"))

    namespace = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    table_arn = f"{namespace}:table/{database}/shipments"
    node = _node_when_recorded(ctx, glue, table_arn)
    assert node["TypeName"] == "DatasetLineageNode", f"the table's node has type {node['TypeName']!r}"
    assert node["SourceIdentifier"] == table_arn, f"the node's source identifier is {node['SourceIdentifier']!r}"
    assert node["Name"] == f"{database}/shipments", f"the node is named {node['Name']!r}"
    forms = _forms(node)
    assert forms.get("DatasetSchema") == {"columns": [{"name": "shipment_id", "type": "string"},
                                                      {"name": "weight_kg", "type": "double"}]}, (
        f"the node's schema form is {forms.get('DatasetSchema')!r}"
    )
    assert forms.get("DatasetLifecycleStateChange") == {"lifecycleStateChange": "CREATE"}, (
        f"the node's lifecycle form is {forms.get('DatasetLifecycleStateChange')!r}"
    )
    assert node["DownstreamNodes"] == [], f"a table nothing reads has downstream {node['DownstreamNodes']!r}"
    assert len(node["UpstreamNodes"]) == 1, f"the new table has upstream nodes {node['UpstreamNodes']!r}"

    by_id = glue.get_lineage_node(Identifier=node["Id"])
    assert (by_id["Id"], by_id["SourceIdentifier"]) == (node["Id"], table_arn), (
        f"reading the node by its id returned {by_id['Id']!r} for {by_id['SourceIdentifier']!r}"
    )

    feeder = glue.get_lineage_node(Identifier=node["UpstreamNodes"][0]["Id"])
    assert {"Id": node["Id"]} in feeder["DownstreamNodes"], (
        f"the table's upstream node lists downstream {feeder['DownstreamNodes']!r}, not the table"
    )
    assert feeder["TypeName"] == "JobLineageNode", f"the table's upstream node has type {feeder['TypeName']!r}"
    assert feeder["SourceIdentifier"] == f"glue_manual.{database}.shipments", (
        f"the job node that records the create is {feeder['SourceIdentifier']!r}"
    )
    assert len(feeder["UpstreamNodes"]) == 1, f"the feeding node has upstream {feeder['UpstreamNodes']!r}"
    location = glue.get_lineage_node(Identifier=feeder["UpstreamNodes"][0]["Id"])
    assert location["SourceIdentifier"] == f"s3://{bucket}/shipments", (
        f"the table is fed by {location['SourceIdentifier']!r}, not its storage location"
    )
    assert location["TypeName"] == "DatasetLineageNode", f"the location node has type {location['TypeName']!r}"

    code, message = _refusal(lambda: glue.get_lineage_node(Identifier=f"{namespace}:table/{database}/returns"))
    assert (code, message) == ("EntityNotFoundException", ""), (
        f"a table never created in the database gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
