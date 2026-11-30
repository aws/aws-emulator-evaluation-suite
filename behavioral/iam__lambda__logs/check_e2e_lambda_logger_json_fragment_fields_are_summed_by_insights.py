"""e2e-lambda-logger-json-fragment-fields-are-summed-by-insights."""
from __future__ import annotations

import io
import json
import time
import zipfile
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-lambda-logger-json-fragment-fields-are-summed-by-insights"
GROUP = "insights"
SERVICES = ['iam', 'lambda', 'logs']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """Bounded retry on an observable condition. RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
#: Seconds kept back from the runner's remaining time for the last query of a re-run loop.
_QUERY_RESERVE_S = 10.0


def _run_query(logs, groups, query: str, *, timeout_s: float = 120.0) -> dict:
    now = int(time.time())
    qid = logs.start_query(
        logGroupNames=groups, startTime=now - 3600, endTime=now + 300, queryString=query
    )["queryId"]
    return _poll_until(
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] in _TERMINAL,
        timeout_s=timeout_s, interval_s=1.0, description=f"query {query!r} reaches a terminal status",
    )


def _rows(resp) -> list[dict]:
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in resp["results"]]


def _query_until(ctx, logs, groups, query: str, predicate, *, what: str, budget_s: float = 180.0) -> list[dict]:
    """Ingestion is eventually consistent: re-run the query until its rows satisfy ``predicate``.
    A query that ends Failed is graded at once, because a Failed query never becomes Complete."""
    left = ctx.time_left()
    if left is not None:
        # One query's time is kept back, so the last query completes before the runner stops the check.
        budget_s = max(1.0, min(budget_s, left - 5.0 - _QUERY_RESERVE_S))
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        resp = _run_query(logs, groups, query, timeout_s=_budget_s(ctx, 120.0))
        assert resp["status"] == "Complete", (
            f"{what}: {query!r} ended {resp['status']!r}; a documented query must complete"
        )
        rows = _rows(resp)
        if predicate(rows):
            return rows
        last = rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {query!r} never returned the expected rows in {budget_s}s; last={last!r}")
        time.sleep(min(3.0, max(0.0, deadline - time.monotonic())))


_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ROLE_PROPAGATION = "cannot be assumed by Lambda"


def _zip(filename: str, source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, source)
    return buf.getvalue()


def _make_role(ctx, iam) -> str:
    """This check's own tagged execution role with AWSLambdaBasicExecutionRole."""
    name = ctx.unique_name("sim2real-behav-lgf-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC), "NoSuchEntity"))
    return role["Role"]["Arn"]


def _reap_log_group(logs, group: str) -> None:
    """A buffered flush can recreate the function's group after delete; reap until it stays gone."""
    quiet = 0
    for _ in range(12):
        if logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups"):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
            if quiet >= 3:
                return
        time.sleep(3)


def _create_function(ctx, lam, logs, **kwargs) -> str:
    """CreateFunction retrying ONLY the documented role-propagation refusal; waits for Active."""
    name = kwargs["FunctionName"]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or _ROLE_PROPAGATION not in msg:
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"CreateFunction({name}) kept failing on role propagation: {msg}")
            time.sleep(3)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    _poll_until(lambda: lam.get_function_configuration(FunctionName=name),
                lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
                timeout_s=_budget_s(ctx, 180.0), interval_s=2.0, description=f"{name} becomes Active")
    return name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function logging JSON through the standard logger (runtime prefix, then the JSON
    fragment) gets the fragment's fields discovered, so Insights sums the order amounts."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _make_role(ctx, ctx.client("iam"))
    code = ("import json, logging\nlog = logging.getLogger()\nlog.setLevel(logging.INFO)\n"
            "def handler(e, c):\n    log.info(json.dumps({'orderId': e['id'], 'amount': e['amt']}))\n")
    fn = _create_function(ctx, lam, logs, FunctionName=ctx.unique_name("sim2real-behav-lgj-"),
                          Runtime="python3.12", Role=role, Handler="index.handler",
                          Code={"ZipFile": _zip("index.py", code)}, Tags={"sim2real": CHECK})
    amounts = [5, 7, 11]
    for i, amt in enumerate(amounts):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"id": f"o{i}", "amt": amt}))
        assert "FunctionError" not in resp, f"invoke {i} failed: {resp['Payload'].read()!r}"
    group = f"/aws/lambda/{fn}"
    _poll_until(lambda: [m for m in _messages(logs, group) if "orderId" in m],
                lambda ms: len(ms) == len(amounts), timeout_s=_budget_s(ctx, 180.0), interval_s=3.0,
                description=f"{len(amounts)} order lines in {group}")
    rows = _query_until(ctx, logs, [group], "filter ispresent(orderId) | stats sum(amount) as total, count(*) as n",
                        lambda r: bool(r), what="embedded JSON fields")
    assert rows == [{"total": str(sum(amounts)), "n": str(len(amounts))}], (
        f"Insights over the logger lines returned {rows!r}; expected total={sum(amounts)}, n={len(amounts)}"
    )


def _messages(logs, group):
    try:
        return [e["message"] for e in logs.filter_log_events(logGroupName=group)["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
