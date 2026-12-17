"""start-data-quality-evaluation-run-without-pass-role-denied-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-data-quality-evaluation-run-without-pass-role-denied-until-granted"
GROUP = "permissions"
SERVICES = ["glue", "iam"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_GLUE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ORDERS = [(n, "open" if n % 4 else "closed") for n in range(1, 21)]
_RULESET = (
    f'Rules = [ RowCount = {len(_ORDERS)}, '
    'ColumnValues "state" in ["open", "closed"], '
    'DistinctValuesCount "state" = 3 ]'
)
_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT"}
_RUN_BUDGET_S = 1200.0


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
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_permitted(fn, *, code: str = "AccessDeniedException", attempts: int = 10):
    """Call ``fn`` until a freshly written IAM policy stops answering ``code``."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _own_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-dqrun-")
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **extra)

    def drain_then_delete() -> None:
        for obj in s3.list_objects_v2(Bucket=name).get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drain_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _new_role(ctx, iam, prefix: str, principal: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _grant(ctx, iam, role: str, policy: str, statements: list) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"))


def _runs_on(glue, db: str, table: str) -> list[str]:
    ids, token = [], None
    source = {"GlueTable": {"DatabaseName": db, "TableName": table}}
    while True:
        kw = {"Filter": {"DataSource": source}}
        if token:
            kw["NextToken"] = token
        page = glue.list_data_quality_ruleset_evaluation_runs(**kw)
        ids += [r["RunId"] for r in page["Runs"]]
        token = page.get("NextToken")
        if not token:
            return ids


def _finish(glue, run_id: str, budget_s: float) -> dict:
    """Poll the evaluation run to a terminal status, raising when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)
        if got["Status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation run still {got['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _cancel_and_finish(glue, run_id: str) -> None:
    if glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"] not in _TERMINAL:
        glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
    _finish(glue, run_id, 600.0)



def _as_caller(ctx, sts, role_arn: str, session: str, retry):
    """A Glue client signing as a fresh session of ``role_arn``."""
    creds = retry(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session), code="AccessDenied")["Credentials"]
    return ctx.client("glue", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _once_permitted(ctx, sts, role_arn: str, prefix: str, retry, call):
    """``call`` a fresh caller session until a newly granted permission is honoured."""
    delay = 2.0
    for attempt in range(10):
        client = _as_caller(ctx, sts, role_arn, ctx.unique_name(prefix), retry)
        try:
            return call(client)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartDataQualityRulesetEvaluationRun is refused when the caller may not iam:PassRole its Role and
    starts no run; once PassRole is granted the same request evaluates the table's rows.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-data-quality-api.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = _own_bucket(ctx, s3)
    csv = "".join(f"{n},{state}\n" for n, state in _ORDERS)
    s3.put_object(Bucket=bucket, Key="orders/orders.csv", Body=csv.encode())

    db = ctx.unique_name("sim2real_xsvc_dqrun_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "orders"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "order_id", "Type": "int"}, {"Name": "state", "Type": "string"}],
            "Location": f"s3://{bucket}/orders/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    })

    ruleset = ctx.unique_name("sim2real-xsvc-dqrun-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset, Ruleset=_RULESET, TargetTable={"DatabaseName": db, "TableName": table},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_data_quality_ruleset(Name=ruleset), "EntityNotFoundException"))

    eval_role, eval_arn = _new_role(ctx, iam, "sim2real-xsvc-dqrun-svc-",
                                    {"Service": "glue.amazonaws.com"})
    iam.attach_role_policy(RoleName=eval_role, PolicyArn=_GLUE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=eval_role, PolicyArn=_GLUE_POLICY), "NoSuchEntity"))
    _grant(ctx, iam, eval_role, "read-orders", [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])

    caller_role, caller_arn = _new_role(ctx, iam, "sim2real-xsvc-dqrun-caller-",
                                        {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _grant(ctx, iam, caller_role, "evaluate", [{"Effect": "Allow", "Resource": "*", "Action": [
        "glue:GetTable", "glue:GetDataQualityRuleset", "glue:StartDataQualityRulesetEvaluationRun"]}])

    session = ctx.unique_name("sim2real-dqrun-")
    caller_glue = _as_caller(ctx, sts, caller_arn, session, _until_permitted)
    # The caller's Glue permissions are in effect before the PassRole refusal is sent.
    _until_permitted(lambda: caller_glue.get_data_quality_ruleset(Name=ruleset))

    def start(client):
        return client.start_data_quality_ruleset_evaluation_run(
            DataSource={"GlueTable": {"DatabaseName": db, "TableName": table}},
            Role=eval_arn, RulesetNames=[ruleset], NumberOfWorkers=2, Timeout=30)

    code, message = _refusal(lambda: start(caller_glue))
    # Only the denied action and resource are graded; the caller's session and the
    # policy-type clause vary with the principal.
    denied = message.partition(" is not authorized to perform: ")[2].split(" because ", 1)[0]
    assert (code, denied) == ("AccessDeniedException", f"iam:PassRole on resource: {eval_arn}"), (
        f"a caller without iam:PassRole on the evaluation role was answered {code!r}, "
        f"denying {denied!r}"
    )
    assert _runs_on(glue, db, table) == [], "the refused start still left an evaluation run"

    _grant(ctx, iam, caller_role, "pass-eval-role", [{
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": eval_arn}])
    run_id = _once_permitted(ctx, sts, caller_arn, "sim2real-dqrun-", _until_permitted, start)["RunId"]
    ctx.on_cleanup(lambda: _cancel_and_finish(glue, run_id))

    done = _finish(glue, run_id, min(_RUN_BUDGET_S, (ctx.time_left() or _RUN_BUDGET_S) - 120.0))
    assert done["Status"] == "SUCCEEDED", (
        f"the run started with the passed role ended {done['Status']!r}: {done.get('ErrorString')!r}"
    )
    assert done["Role"] == eval_arn, "the evaluation run does not report the role it was given"
    assert _runs_on(glue, db, table) == [run_id], "the table does not list exactly the granted run"

    result_ids = done.get("ResultIds", [])
    assert len(result_ids) == 1, f"the run linked {len(result_ids)} result(s), expected 1"
    result = glue.get_data_quality_result(ResultId=result_ids[0])
    outcomes = sorted(r["Result"] for r in result["RuleResults"])
    assert outcomes == ["FAIL", "PASS", "PASS"], (
        f"rule outcomes over {len(_ORDERS)} rows with two states were {outcomes!r}, "
        "expected the row count and value set to pass and the distinct count of 3 to fail"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
