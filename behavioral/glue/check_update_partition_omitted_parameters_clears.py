"""update-partition-omitted-parameters-clears."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "update-partition-omitted-parameters-clears"
GROUP = "partition"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PartitionInput that omits Parameters clears the partition's prior map rather than
    leaving it in place: GetPartition then returns no Parameters key at all."""
    glue = ctx.client("glue")
    db_name = ctx.unique_name("sim2real-behav-glue-db-")
    glue.create_database(DatabaseInput={"Name": db_name})
    ctx.on_cleanup(lambda: glue.delete_database(Name=db_name))
    tbl_name = ctx.unique_name("sim2real-behav-glue-tbl-")
    glue.create_table(
        DatabaseName=db_name,
        TableInput={
            "Name": tbl_name,
            "StorageDescriptor": {
                "Columns": [{"Name": "payload", "Type": "string"}],
                "Location": f"s3://example-bucket/{tbl_name}/",
            },
            "PartitionKeys": [{"Name": "zone", "Type": "string"}],
        },
    )
    ctx.on_cleanup(lambda: glue.delete_table(DatabaseName=db_name, Name=tbl_name))

    glue.create_partition(
        DatabaseName=db_name,
        TableName=tbl_name,
        PartitionInput={
            "Values": ["apac"],
            "StorageDescriptor": {
                "Columns": [{"Name": "payload", "Type": "string"}],
                "Location": f"s3://example-bucket/{tbl_name}/zone=apac/",
            },
            "Parameters": {"tier": "gold"},
        },
    )

    before = glue.get_partition(
        DatabaseName=db_name, TableName=tbl_name, PartitionValues=["apac"]
    )["Partition"]
    assert before["Parameters"] == {"tier": "gold"}, before["Parameters"]

    # The update's PartitionInput carries no Parameters key at all, as opposed to an
    # explicit empty map.
    glue.update_partition(
        DatabaseName=db_name,
        TableName=tbl_name,
        PartitionValueList=["apac"],
        PartitionInput={
            "Values": ["apac"],
            "StorageDescriptor": {
                "Columns": [{"Name": "payload", "Type": "string"}],
                "Location": f"s3://example-bucket/{tbl_name}/zone=apac/",
            },
        },
    )

    after = glue.get_partition(
        DatabaseName=db_name, TableName=tbl_name, PartitionValues=["apac"]
    )["Partition"]
    # GetPartition omits the Parameters key of a partition that holds none.
    assert "Parameters" not in after, (
        f"omitting Parameters on update_partition must clear the prior map, leaving no "
        f"Parameters key; found {after.get('Parameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
