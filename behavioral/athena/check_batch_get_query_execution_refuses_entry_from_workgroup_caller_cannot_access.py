"""batch-get-query-execution-refuses-entry-from-workgroup-caller-cannot-access."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-query-execution-refuses-entry-from-workgroup-caller-cannot-access"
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


def _role(ctx, iam, label: str, policy: str) -> str:
    """A role this account may assume, carrying ``policy`` inline; returns its ARN."""
    name = ctx.unique_name(f"sim2real-behav-athena-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda rn=name: iam.delete_role(RoleName=rn), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="workgroup-scope", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda rn=name: iam.delete_role_policy(RoleName=rn, PolicyName="workgroup-scope"), "NoSuchEntity"
    ))
    return arn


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
    """A caller allowed on one workgroup gets its execution back from a batch, while the execution
    from a workgroup it cannot access is listed unprocessed with its own code and message; a caller
    granted both workgroups gets both from the identical batch.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/workgroups-troubleshooting.html
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    allowed_wg = _make_workgroup(ctx, athena, "open")
    denied_wg = _make_workgroup(ctx, athena, "shut")

    budget_s = max(30.0, min(180.0, (ctx.time_left() or 900.0) - 120))
    allowed_q = _run_to_end(athena, allowed_wg, "SELECT 'reachable' AS side", budget_s)
    denied_q = _run_to_end(athena, denied_wg, "SELECT 'withheld' AS side", budget_s)

    scoped = _scoped_athena(ctx, _role(ctx, iam, "wgscope", _scope_policy(ctx, allowed_wg)),
                            ctx.unique_name("sim2real-wgscope-"))
    twin = _scoped_athena(ctx, _role(ctx, iam, "wgboth", _scope_policy(ctx, allowed_wg, denied_wg)),
                          ctx.unique_name("sim2real-wgboth-"))

    control = _batch_until(scoped, [allowed_q], {allowed_q})
    assert control["UnprocessedQueryExecutionIds"] == [], (
        f"the permitted-only batch left {control['UnprocessedQueryExecutionIds']!r} unprocessed"
    )

    mixed = scoped.batch_get_query_execution(QueryExecutionIds=[denied_q, allowed_q])
    returned = [(e["QueryExecutionId"], e["WorkGroup"], e["Status"]["State"]) for e in mixed["QueryExecutions"]]
    assert returned == [(allowed_q, allowed_wg, "SUCCEEDED")], (
        f"the mixed batch returned {len(returned)} execution(s): "
        f"{[(wg == allowed_wg, st) for _, wg, st in returned]!r} (permitted workgroup?, state)"
    )
    refused = mixed["UnprocessedQueryExecutionIds"]
    assert [u.get("QueryExecutionId") for u in refused] == [denied_q], (
        f"the mixed batch left {len(refused)} unprocessed entr(y/ies), matching the withheld id: "
        f"{[u.get('QueryExecutionId') == denied_q for u in refused]!r}"
    )
    code, message = refused[0].get("ErrorCode"), refused[0].get("ErrorMessage") or ""
    assert code == "UNAUTHORIZED", f"the withheld entry carries ErrorCode {code!r}"
    assert (message.startswith("Access to QueryExecution ") and message.endswith(" is not authorized")
            and denied_q in message), (
        f"the withheld entry's ErrorMessage is {message!r}"
    )

    single = _error(lambda: scoped.get_query_execution(QueryExecutionId=denied_q))
    assert single == (
        "AccessDeniedException",
        "You are not authorized to perform: athena:GetQueryExecution on the resource. After your "
        "AWS administrator or you have updated your permissions, please try again.",
    ), (
        f"reading the withheld execution alone was refused with {single!r}"
    )

    owner = athena.batch_get_query_execution(QueryExecutionIds=[denied_q, allowed_q])
    assert owner["UnprocessedQueryExecutionIds"] == [], (
        f"the account's own batch left {owner['UnprocessedQueryExecutionIds']!r} unprocessed"
    )
    assert sorted(e["QueryExecutionId"] for e in owner["QueryExecutions"]) == sorted([denied_q, allowed_q]), (
        f"the account's own batch returned {len(owner['QueryExecutions'])} execution(s), expected 2"
    )

    granted = _batch_until(twin, [denied_q, allowed_q], {denied_q, allowed_q})
    assert granted["UnprocessedQueryExecutionIds"] == [], (
        f"a caller granted both workgroups left {granted['UnprocessedQueryExecutionIds']!r}"
    )
    by_id = {e["QueryExecutionId"]: e["WorkGroup"] for e in granted["QueryExecutions"]}
    assert by_id == {denied_q: denied_wg, allowed_q: allowed_wg}, (
        "for a caller granted both workgroups each execution should name its own workgroup; got "
        f"{[(wg == allowed_wg, wg == denied_wg) for wg in by_id.values()]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
