"""lf-select-grant-without-iam-get-table-is-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lf-select-grant-without-iam-get-table-is-denied"
GROUP = "permission-chain"
SERVICES = ["glue", "iam", "lakeformation"]

#: Bounded wait for IAM and Lake Formation to see a role created moments earlier.
_PROPAGATION_S = 180.0
_SESSION = "catalog-reader"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming the response."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retry_propagation(fn, codes: tuple[str, ...]):
    """``fn()``, retried with backoff while a fresh role still answers one of ``codes``."""
    deadline = time.monotonic() + _PROPAGATION_S
    delay = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] not in codes or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    return fn()


def _reader(ctx, partition: str, table_resource: dict, actions: list[str]):
    """A role this account may assume, allowed ``actions`` by IAM and granted Lake Formation SELECT
    on ``table_resource``; returns its ARN and a Glue client signed as it."""
    iam = ctx.client("iam")
    lf = ctx.client("lakeformation")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-xsvc-lfreader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions,
                                                   "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="catalog-read", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-read"),
                             "NoSuchEntity"))
    principal = {"DataLakePrincipalIdentifier": arn}
    _retry_propagation(lambda: lf.grant_permissions(Principal=principal, Resource=table_resource,
                                                    Permissions=["SELECT"]),
                       ("InvalidInputException",))
    ctx.on_cleanup(_teardown(lambda: lf.revoke_permissions(Principal=principal,
                                                           Resource=table_resource,
                                                           Permissions=["SELECT"]),
                             "EntityNotFoundException", "InvalidInputException"))
    creds = _retry_propagation(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION)["Credentials"],
        ("AccessDenied",))
    client = ctx.client("glue", creds={"aws_access_key_id": creds["AccessKeyId"],
                                       "aws_secret_access_key": creds["SecretAccessKey"],
                                       "aws_session_token": creds["SessionToken"]})
    return arn, client


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role holding a Lake Formation SELECT grant on a table is still refused glue:GetTable when
    no IAM policy allows it, while a twin role whose IAM policy adds the action reads the table.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/lf-permissions-reference.html
    """
    glue = ctx.client("glue")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    db = ctx.unique_name("sim2real_xsvc_lfdb_").replace("-", "_").lower()
    table = "readings"

    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {"Columns": [{"Name": "sensor", "Type": "string"},
                                              {"Name": "value", "Type": "int"}]},
        },
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    table_resource = {"Table": {"DatabaseName": db, "Name": table}}
    denied_arn, denied = _reader(
        ctx, partition, table_resource, ["glue:GetDatabase", "lakeformation:GetDataAccess"])
    _, allowed = _reader(
        ctx, partition, table_resource,
        ["glue:GetDatabase", "glue:GetTable", "lakeformation:GetDataAccess"])

    read = _retry_propagation(lambda: allowed.get_table(DatabaseName=db, Name=table),
                              ("AccessDeniedException",))["Table"]
    cols = [c["Name"] for c in read["StorageDescriptor"]["Columns"]]
    assert (read["DatabaseName"], read["Name"], cols) == (db, table, ["sensor", "value"]), (
        f"the role allowed glue:GetTable read {read.get('DatabaseName')!r}.{read.get('Name')!r} "
        f"with columns {cols!r}"
    )

    seen_db = _retry_propagation(lambda: denied.get_database(Name=db),
                                 ("AccessDeniedException",))["Database"]["Name"]
    assert seen_db == db, f"the denied role's GetDatabase returned {seen_db!r}, expected {db!r}"

    code, message = _refusal(lambda: denied.get_table(DatabaseName=db, Name=table))
    action = "is not authorized to perform: glue:GetTable on resource: "
    reason = " because no identity-based policy allows the glue:GetTable action"
    assert (code == "AccessDeniedException" and message.startswith("User: ")
            and action in message and message.endswith(reason)), (
        f"GetTable without the IAM action answered {code!r} {message!r}, expected "
        f"AccessDeniedException naming glue:GetTable and ending {reason!r}"
    )

    lf = ctx.client("lakeformation")
    entries = lf.list_permissions(Principal={"DataLakePrincipalIdentifier": denied_arn},
                                  Resource=table_resource)["PrincipalResourcePermissions"]
    held = sorted({p for e in entries
                   if e["Principal"]["DataLakePrincipalIdentifier"] == denied_arn
                   for p in e["Permissions"]})
    assert "SELECT" in held, (
        f"after the refusal Lake Formation lists {held!r} for the denied role, without its SELECT"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
