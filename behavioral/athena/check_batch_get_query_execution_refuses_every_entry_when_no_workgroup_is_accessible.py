"""batch-get-query-execution-refuses-every-entry-when-no-workgroup-is-accessible."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-query-execution-refuses-every-entry-when-no-workgroup-is-accessible"
GROUP = "query-execution"
SERVICES = ["athena"]

_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_workgroup(ctx, athena, label: str) -> str:
    name = ctx.unique_name(f"sim2real-behav-athena-{label}-")
    athena.create_work_group(
        Name=name,
        Description="sim2real workgroup access scope",
        Configuration={
            "ManagedQueryResultsConfiguration": {"Enabled": True},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda wg=name: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))
    return name


def _run_to_end(athena, workgroup: str, sql: str, budget_s: float) -> str:
    """Start ``sql`` in ``workgroup`` and return its id once it reaches a terminal state."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]
        if state in _TERMINAL:
            assert state == "SUCCEEDED", f"the query {sql!r} ended {state!r}"
            return qid
        if time.monotonic() > deadline:
            raise AssertionError(f"the query {sql!r} was still {state!r} after {budget_s:.0f}s")
        time.sleep(1)


def _scope_policy(ctx, *workgroups: str) -> str:
    arns = [f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{wg}" for wg in workgroups]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["athena:BatchGetQueryExecution", "athena:GetQueryExecution"],
            "Resource": arns,
        }],
    })


def _scoped_athena(ctx, role_arn: str, session: str):
    """An Athena client signed as ``role_arn``; retries AssumeRole while the new role propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("athena", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _batch_until(athena, ids: list[str], want_returned: set[str]) -> dict:
    """The batch answer once it returns exactly ``want_returned``; waits out policy propagation."""
    answer: dict = {}
    for attempt in range(10):
        answer = athena.batch_get_query_execution(QueryExecutionIds=ids)
        if {e["QueryExecutionId"] for e in answer["QueryExecutions"]} == want_returned:
            return answer
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(
        f"the batch never returned the {len(want_returned)} permitted execution(s); last answer "
        f"returned {len(answer.get('QueryExecutions', []))} and left "
        f"{[(u.get('ErrorCode'), u.get('ErrorMessage')) for u in answer.get('UnprocessedQueryExecutionIds', [])]!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it answered {answer!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch naming only executions from a workgroup the caller cannot access refuses every entry,
    while the same caller's batch from its permitted workgroup still answers.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/workgroups-troubleshooting.html
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    allowed_wg = _make_workgroup(ctx, athena, "open")
    denied_wg = _make_workgroup(ctx, athena, "shut")

    budget_s = max(30.0, min(180.0, (ctx.time_left() or 900.0) - 120))
    allowed_q = _run_to_end(athena, allowed_wg, "SELECT 1 AS permitted", budget_s)
    withheld = [
        _run_to_end(athena, denied_wg, "SELECT 2 AS first_withheld", budget_s),
        _run_to_end(athena, denied_wg, "SELECT 3 AS second_withheld", budget_s),
    ]

    role = ctx.unique_name("sim2real-behav-athena-wgonly-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="one-workgroup",
                        PolicyDocument=_scope_policy(ctx, allowed_wg))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="one-workgroup"), "NoSuchEntity"
    ))
    scoped = _scoped_athena(ctx, role_arn, ctx.unique_name("sim2real-wgonly-"))

    control = _batch_until(scoped, [allowed_q], {allowed_q})
    assert control["UnprocessedQueryExecutionIds"] == [], (
        f"the permitted-only batch left {control['UnprocessedQueryExecutionIds']!r} unprocessed"
    )

    neighbour = scoped.batch_get_query_execution(QueryExecutionIds=[withheld[0], allowed_q])
    assert [e["QueryExecutionId"] for e in neighbour["QueryExecutions"]] == [allowed_q], (
        f"the neighbour batch returned {len(neighbour['QueryExecutions'])} execution(s), expected 1"
    )
    assert [u.get("QueryExecutionId") for u in neighbour["UnprocessedQueryExecutionIds"]] == [withheld[0]], (
        f"the neighbour batch left {len(neighbour['UnprocessedQueryExecutionIds'])} unprocessed, expected 1"
    )

    answer = scoped.batch_get_query_execution(QueryExecutionIds=withheld)
    assert answer["QueryExecutions"] == [], (
        f"a batch of only withheld executions returned {len(answer['QueryExecutions'])} of them"
    )
    refused = {u.get("QueryExecutionId"): (u.get("ErrorCode"), u.get("ErrorMessage"))
               for u in answer["UnprocessedQueryExecutionIds"]}
    assert len(answer["UnprocessedQueryExecutionIds"]) == 2 and set(refused) == set(withheld), (
        f"the all-withheld batch left {len(answer['UnprocessedQueryExecutionIds'])} unprocessed "
        f"entr(y/ies), {len(set(refused) & set(withheld))} of them naming a requested id"
    )
    for qid in withheld:
        code, message = refused[qid][0], refused[qid][1] or ""
        assert code == "UNAUTHORIZED", f"one withheld entry carries ErrorCode {code!r}"
        assert (message.startswith("Access to QueryExecution ") and message.endswith(" is not authorized")
                and qid in message), (
            f"one withheld entry's ErrorMessage is {message!r}"
        )

    unknown = ["0b7e4c2a-5d19-4f63-a8e0-93c1d6f27b45", "e48a1f90-2c6d-4b3e-9a75-6d0f8b1c3e27"]
    code_msg = _error(lambda: scoped.batch_get_query_execution(QueryExecutionIds=unknown))
    assert code_msg == ("InvalidRequestException", "At least one valid query execution Id is required."), (
        f"the same caller's batch of never-started ids was refused with {code_msg!r}"
    )

    owner = athena.batch_get_query_execution(QueryExecutionIds=withheld)
    assert owner["UnprocessedQueryExecutionIds"] == [], (
        f"the account's own batch of the withheld executions left "
        f"{len(owner['UnprocessedQueryExecutionIds'])} unprocessed"
    )
    assert {e["QueryExecutionId"]: e["WorkGroup"] for e in owner["QueryExecutions"]} == {
        qid: denied_wg for qid in withheld
    }, f"the account's own batch returned {len(owner['QueryExecutions'])} execution(s), expected 2 in one workgroup"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
