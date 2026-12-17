"""find-matches-transform-without-primary-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "find-matches-transform-without-primary-key-rejected"
GROUP = "ml-transforms"
SERVICES = ["glue", "iam"]

_GLUE_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"


def _refused(call):
    """(code, message) ``call`` is refused with; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _glue_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-fmkey-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_SERVICE_POLICY), "NoSuchEntity"))
    return arn


def _orders_table(ctx, glue):
    database = ctx.unique_name("sim2real_behav_fmkey_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "orders",
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "order_ref", "Type": "string"}, {"Name": "buyer", "Type": "string"},
                        {"Name": "postcode", "Type": "string"}],
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="orders"),
                             "EntityNotFoundException"))
    return database


def _named(glue, name: str) -> list:
    """Ids of the transforms named ``name``, across every page."""
    found, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = glue.get_ml_transforms(Filter={"Name": name}, **extra)
        found += [t["TransformId"] for t in page.get("Transforms", []) if t.get("Name") == name]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """CreateMLTransform refuses a FIND_MATCHES transform without FindMatchesParameters, and one whose
    FindMatchesParameters lack a primary key, creating neither; naming the key column creates it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/exceptions-machine-learning.html
    """
    glue, iam = ctx.client("glue"), ctx.client("iam")
    role_arn = _glue_role(ctx, iam)
    database = _orders_table(ctx, glue)

    def request(name: str, parameters: dict) -> dict:
        return {"Name": name, "Role": role_arn, "Parameters": parameters,
                "InputRecordTables": [{"DatabaseName": database, "TableName": "orders"}],
                "GlueVersion": "2.0", "MaxCapacity": 2.0, "Tags": {"sim2real": CHECK}}

    keyed = ctx.unique_name("sim2real-behav-fmkey-keyed-")
    control = request(keyed, {"TransformType": "FIND_MATCHES",
                              "FindMatchesParameters": {"PrimaryKeyColumnName": "order_ref"}})
    for attempt in range(10):
        try:
            transform_id = glue.create_ml_transform(**control)["TransformId"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Glue yet.
            if attempt == 9 or exc.response["Error"]["Code"] not in (
                    "AccessDeniedException", "InvalidInputException"):
                raise
            time.sleep(min(2 ** attempt, 15))
    assert isinstance(transform_id, str) and re.fullmatch(r"tfm-[0-9a-f]{40}", transform_id), (
        f"CreateMLTransform returned a TransformId of {len(str(transform_id))} characters, not tfm- and 40 hex digits"
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_ml_transform(TransformId=transform_id),
                             "EntityNotFoundException"))
    stored = glue.get_ml_transform(TransformId=transform_id)["Parameters"]
    assert stored == {"TransformType": "FIND_MATCHES",
                      "FindMatchesParameters": {"PrimaryKeyColumnName": "order_ref"}}, (
        f"the keyed transform stores Parameters {stored!r}"
    )

    bare = ctx.unique_name("sim2real-behav-fmkey-bare-")
    got = _refused(lambda: glue.create_ml_transform(**request(bare, {"TransformType": "FIND_MATCHES"})))
    assert got == ("InvalidInputException", "Find Matches parameters have not been set"), (
        f"a FIND_MATCHES transform with no FindMatchesParameters was refused with {got!r}"
    )
    keyless = ctx.unique_name("sim2real-behav-fmkey-keyless-")
    got = _refused(lambda: glue.create_ml_transform(**request(
        keyless, {"TransformType": "FIND_MATCHES", "FindMatchesParameters": {"PrecisionRecallTradeoff": 0.9}})))
    assert got == ("InvalidInputException", "A primary key must be specified in Find Matches parameters"), (
        f"FindMatchesParameters without PrimaryKeyColumnName were refused with {got!r}"
    )

    assert _named(glue, bare) == [], f"the refused bare request left transforms {_named(glue, bare)!r}"
    assert _named(glue, keyless) == [], (
        f"the refused keyless request left transforms {_named(glue, keyless)!r}"
    )
    assert _named(glue, keyed) == [transform_id], (
        f"transforms named after the keyed request: {_named(glue, keyed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
