"""data-quality-run-on-uncataloged-table-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-run-on-uncataloged-table-rejected"
GROUP = "data-quality"
SERVICES = ["glue"]

_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ENDED = ("STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT")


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
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _make_role(ctx, iam, bucket: str) -> str:
    """A Glue-assumable role reading the catalog and exactly the check's own bucket."""
    name = ctx.unique_name("sim2real-behav-dqrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        "CreateRole returned an ARN that is not this account's role under the root path")
    iam.attach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="bucket-read", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-read"), "NoSuchEntity"))
    return arn


def _cancel_and_settle(glue, run_id: str, budget_s: float):
    """Cancel the run unless it has ended, then wait until it reports an ended status."""

    def settle() -> None:
        status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]
        if status not in _ENDED:
            glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
        deadline = time.monotonic() + budget_s
        while status not in _ENDED:
            if time.monotonic() > deadline:
                raise AssertionError(f"run still {status!r} after {budget_s}s of waiting")
            time.sleep(2)
            status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]

    return settle


def _through_role_propagation(fn, attempts: int = 8):
    """Call ``fn``, retrying while Glue cannot yet assume the newly created role."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err["Code"] == "InvalidInputException"
                       and "Unable to assume role" in err.get("Message", ""))
            if not pending or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _catalog_table(ctx, glue, database: str, name: str, location: str) -> None:
    """Catalog a two-column CSV table over ``location``."""
    glue.create_table(DatabaseName=database, TableInput={
        "Name": name,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "int"}, {"Name": "label", "Type": "string"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=name),
                             "EntityNotFoundException"))


def _runs_for(glue, source: dict) -> set[str]:
    ids: set[str] = set()
    kwargs: dict = {"Filter": {"DataSource": source}}
    while True:
        page = glue.list_data_quality_ruleset_evaluation_runs(**kwargs)
        ids.update(r["RunId"] for r in page.get("Runs", []))
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ruleset evaluation run over a table the database does not hold is refused and leaves no
    run; once the table is cataloged the identical request starts a run over it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-data-quality-api.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-dqsrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="orders/part-0.csv", Body=b"1,alpha\n2,beta\n3,gamma\n")
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="orders/part-0.csv"), "NoSuchKey"))

    role_arn = _make_role(ctx, iam, bucket)

    database = ctx.unique_name("sim2real_behav_dqdb_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))

    ruleset = ctx.unique_name("sim2real-behav-dqrules-")
    glue.create_data_quality_ruleset(
        Name=ruleset, Ruleset='Rules = [ IsComplete "id" ]', Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=ruleset),
                             "EntityNotFoundException"))

    # The ruleset, the role and the database exist; only the table is not yet cataloged.
    table = "orders"
    source = {"GlueTable": {"DatabaseName": database, "TableName": table}}

    def start():
        return glue.start_data_quality_ruleset_evaluation_run(
            DataSource=source, Role=role_arn, RulesetNames=[ruleset], NumberOfWorkers=2)

    code, message = _refusal(start)
    assert (code, message) == ("InvalidInputException", "Entity Not Found"), (
        f"a run over the uncataloged table {table!r} was refused with {code!r}: {message!r}")
    leaked = _runs_for(glue, source)
    assert leaked == set(), f"the refused request left {len(leaked)} run(s) for the table"

    _catalog_table(ctx, glue, database, table, f"s3://{bucket}/orders/")

    # Restored: the identical request now starts a run over the cataloged table.
    run_id = _through_role_propagation(start)["RunId"]
    ctx.on_cleanup(_cancel_and_settle(glue, run_id, _wait_s(ctx, 240.0)))
    assert re.fullmatch(r"dqrun-[0-9a-f]+", run_id), (
        f"the started run's RunId is {len(run_id)} characters beginning "
        f"{run_id.split('-')[0][:6]!r}, not dqrun- and hex digits")
    described = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)
    assert described["RulesetNames"] == [ruleset], (
        f"the started run names rulesets {described['RulesetNames']!r}, expected [{ruleset!r}]")
    # The run records the source resolved to the caller's own catalog.
    resolved = {"GlueTable": {**source["GlueTable"], "CatalogId": ctx.account}}
    assert described["DataSource"] == resolved, (
        f"the started run reads {described['DataSource']!r}, expected {resolved!r}")

    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    listed = _runs_for(glue, source)
    while listed != {run_id} and time.monotonic() < deadline:
        time.sleep(2)
        listed = _runs_for(glue, source)
    assert listed == {run_id}, (
        f"the runs listed for the table are {len(listed)} id(s), expected only the started run")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
