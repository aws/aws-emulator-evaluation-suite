"""configured-table-association-role-arn-over-512-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configured-table-association-role-arn-over-512-chars-rejected"
GROUP = "request-limits"
SERVICES = ["cleanrooms"]

_LABEL = {"sim2real": CHECK}
_ARN_LIMIT = 512


def _gone_is_fine(undo, *missing_codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted, anything else raises."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return run_it


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _once_role_settles(fn):
    """Call ``fn``, retrying a bounded number of times while Clean Rooms cannot yet assume a new role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            settling = (exc.response["Error"]["Code"] == "AccessDeniedException"
                        or exc.response.get("reason") == "IAM_SYNCHRONIZATION_DELAY")
            if not settling or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _close_collaboration(cr, collaboration_id: str, membership: dict) -> None:
    """Delete the collaboration, wait for the creator's membership to show it, then delete that too."""
    cr.delete_collaboration(collaborationIdentifier=collaboration_id)
    if "id" not in membership:
        return
    deadline = time.monotonic() + 40
    status = None
    while time.monotonic() < deadline:
        status = cr.get_membership(membershipIdentifier=membership["id"])["membership"]["status"]
        if status == "COLLABORATION_DELETED":
            break
        time.sleep(2)
    else:
        raise AssertionError(f"membership status stayed {status!r} after its collaboration was deleted")
    _gone_is_fine(lambda: cr.delete_membership(membershipIdentifier=membership["id"]),
                  "ResourceNotFoundException")()


def _poll(read, done, ctx):
    """Re-read until ``done`` holds, bounded under the check's remaining time; return the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90.0)))
    while True:
        value = read()
        if done(value) or time.monotonic() > deadline:
            return value
        time.sleep(2)


def _role_arn_of_length(account: str, path_body: str, role_name: str) -> str:
    return f"arn:aws:iam::{account}:role/{path_body}/{role_name}"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateConfiguredTableAssociation refuses a roleArn of 513 characters with ValidationException and
    creates nothing, while a real role whose ARN is exactly 512 characters is accepted and read back.
    """
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cr = ctx.client("cleanrooms")
    account = ctx.account

    bucket = ctx.unique_name("sim2real-crarn-").lower().replace("_", "-")[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone_is_fine(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    database = ctx.unique_name("sim2real_crarn_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags=_LABEL)
    ctx.on_cleanup(_gone_is_fine(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "orders", "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "order_ref", "Type": "string"}, {"Name": "amount", "Type": "int"}],
            "Location": f"s3://{bucket}/orders/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_gone_is_fine(lambda: glue.delete_table(DatabaseName=database, Name="orders"),
                                 "EntityNotFoundException"))

    table_id = cr.create_configured_table(
        name=ctx.unique_name("sim2real-crarn-orders-"),
        tableReference={"glue": {"databaseName": database, "tableName": "orders"}},
        allowedColumns=["order_ref", "amount"], analysisMethod="DIRECT_QUERY", tags=_LABEL,
    )["configuredTable"]["id"]
    ctx.on_cleanup(_gone_is_fine(lambda: cr.delete_configured_table(configuredTableIdentifier=table_id),
                                 "ResourceNotFoundException"))

    collaboration_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crarn-"), description="role arn length bound", members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"], creatorDisplayName="table owner",
        queryLogStatus="DISABLED", tags=_LABEL,
    )["collaboration"]["id"]
    membership: dict[str, str] = {}
    ctx.on_cleanup(lambda: _close_collaboration(cr, collaboration_id, membership))
    membership["id"] = cr.create_membership(
        collaborationIdentifier=collaboration_id, queryLogStatus="DISABLED", tags=_LABEL,
    )["membership"]["id"]
    membership_id = membership["id"]

    role_name = ctx.unique_name("sim2real-crarn-")[:64]
    # The role's path pads its ARN to exactly the documented maximum length.
    padding = _ARN_LIMIT - len(_role_arn_of_length(account, "", role_name))
    path_body = "p" * padding
    at_limit = _role_arn_of_length(account, path_body, role_name)
    over_limit = _role_arn_of_length(account, path_body + "p", role_name)
    assert (len(at_limit), len(over_limit)) == (_ARN_LIMIT, _ARN_LIMIT + 1), (
        f"built ARNs of lengths {len(at_limit)} and {len(over_limit)}")

    code, message = _refused(lambda: cr.create_configured_table_association(
        name="orders_view", membershipIdentifier=membership_id, configuredTableIdentifier=table_id,
        roleArn=over_limit, tags=_LABEL,
    ))
    assert (code, message) == (
        "ValidationException",
        f"The following request parameter is invalid: Value '{over_limit}' at 'roleArn' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ARN_LIMIT}.",
    ), f"a {len(over_limit)}-character roleArn was refused with {(code, message)!r}"
    after_refusal = cr.list_configured_table_associations(
        membershipIdentifier=membership_id)["configuredTableAssociationSummaries"]
    assert after_refusal == [], f"the refused create left associations {after_refusal!r}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}
    role_arn = iam.create_role(
        RoleName=role_name, Path=f"/{path_body}/", AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_is_fine(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == at_limit, f"IAM returned a role ARN of length {len(role_arn)}, not the padded one"
    reads = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartition",
                    "glue:GetPartitions", "glue:BatchGetPartition"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="catalog-read", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_gone_is_fine(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="catalog-read"), "NoSuchEntity"))

    association_id = _once_role_settles(lambda: cr.create_configured_table_association(
        name="orders_view", membershipIdentifier=membership_id, configuredTableIdentifier=table_id,
        roleArn=at_limit, tags=_LABEL,
    ))["configuredTableAssociation"]["id"]
    ctx.on_cleanup(_gone_is_fine(lambda: cr.delete_configured_table_association(
        configuredTableAssociationIdentifier=association_id, membershipIdentifier=membership_id),
        "ResourceNotFoundException"))

    stored = cr.get_configured_table_association(
        configuredTableAssociationIdentifier=association_id, membershipIdentifier=membership_id,
    )["configuredTableAssociation"]
    assert (stored["roleArn"], stored["configuredTableId"], stored["name"]) == (at_limit, table_id, "orders_view"), (
        f"the association read back roleArn of length {len(stored['roleArn'])}, "
        f"table {stored['configuredTableId']!r}, name {stored['name']!r}")
    listed = _poll(lambda: cr.list_configured_table_associations(
        membershipIdentifier=membership_id)["configuredTableAssociationSummaries"],
        lambda found: any(a["id"] == association_id for a in found), ctx)
    assert [a["id"] for a in listed] == [association_id], f"the membership lists associations {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
