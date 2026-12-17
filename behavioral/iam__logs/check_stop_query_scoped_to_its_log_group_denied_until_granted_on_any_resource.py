"""stop-query-scoped-to-its-log-group-denied-until-granted-on-any-resource."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-query-scoped-to-its-log-group-denied-until-granted-on-any-resource"
GROUP = "insights-authorization"
SERVICES = ["iam", "logs"]

_LINES = ["alpha ok", "bravo ok", "charlie ok"]
_QUERY = "fields @message | sort @timestamp asc"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _session(ctx, role_arn: str, session_name: str):
    """A logs client under the assumed role, retried while the new role's trust propagates."""
    sts = ctx.client("sts")
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name,
                                DurationSeconds=900)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    return ctx.client("logs", creds={"aws_access_key_id": c["AccessKeyId"],
                                     "aws_secret_access_key": c["SecretAccessKey"],
                                     "aws_session_token": c["SessionToken"]})


def _start(logs, group: str, start_s: int, end_s: int) -> str:
    """Start the insights query, retried while the role's grant propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return logs.start_query(logGroupName=group, startTime=start_s, endTime=end_s,
                                    queryString=_QUERY)["queryId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("StartQuery was never attempted")


def _terminal(logs, query_id: str) -> dict:
    """GetQueryResults once the query has left Scheduled and Running."""
    deadline = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=query_id)
        if res["status"] not in ("Scheduled", "Running"):
            return res
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {res['status']!r} after 120 s")
        time.sleep(1)


def _stop(logs, query_id: str) -> tuple:
    """StopQuery's answer: ``("ok", success)`` or ``("error", code, message)``, the message cut
    before the parenthetical that carries the request id."""
    try:
        return "ok", logs.stop_query(queryId=query_id)["success"]
    except ClientError as exc:
        msg = exc.response["Error"]["Message"].split(" (Service: ")[0]
        return "error", exc.response["Error"]["Code"], msg


def _messages(res: dict) -> list:
    return [f["value"] for row in res["results"] for f in row if f["field"] == "@message"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopQuery acts on no resource, so a grant scoped to the query's log group is refused while
    the same grant lets the session start that query; granting StopQuery on "*" lets it stop one,
    and a stop of an ended query is then refused only for the query's state.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/iam-identity-based-access-control-cwl.html
    """
    owner = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("sim2real-xsvc-stopq-")
    stream = "s1"
    role = ctx.unique_name("sim2real-xsvc-stopq-")
    session_name = "sim2real-stopq"

    owner.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: owner.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    owner.create_log_stream(logGroupName=group, logStreamName=stream)
    now_ms = int(time.time() * 1000)
    owner.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": now_ms - 3000 + i, "message": line} for i, line in enumerate(_LINES)])

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    group_arns = [f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                  f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"]
    scoped = {"Effect": "Allow", "Action": ["logs:StartQuery", "logs:StopQuery"],
              "Resource": group_arns}
    iam.put_role_policy(RoleName=role, PolicyName="insights", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [scoped]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="insights"),
                             "NoSuchEntity"))

    team = _session(ctx, role_arn, session_name)
    start_s, end_s = now_ms // 1000 - 600, now_ms // 1000 + 600

    # The log-group grant is in force: the session starts a query on the group.
    first = _start(team, group, start_s, end_s)
    got = _refused(lambda: team.stop_query(queryId=first))
    expected = ("AccessDeniedException",
                f"User with accountId: {ctx.account} is not authorized to perform StopQuery "
                f"on resources .")
    assert got == expected, f"StopQuery under a log-group-scoped grant returned {got!r}, " \
                            f"expected {expected!r}"

    # The refused stop changed nothing: the query runs to completion over every line.
    done = _terminal(owner, first)
    assert done["status"] == "Complete", (
        f"the query whose stop was refused ended {done['status']!r}, expected 'Complete'")
    assert _messages(done) == _LINES, (
        f"the completed query returned {_messages(done)!r}, expected {_LINES!r}")

    anywhere = {"Effect": "Allow", "Action": "logs:StopQuery", "Resource": "*"}
    iam.put_role_policy(RoleName=role, PolicyName="insights", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [scoped, anywhere]}))

    # The wider grant propagates to the open session; each attempt stops a fresh query.
    second = None
    outcome = None
    delay = 2.0
    for attempt in range(10):
        second = _start(team, group, start_s, end_s)
        outcome = _stop(team, second)
        if outcome[:2] != ("error", "AccessDeniedException") or attempt == 9:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    final = _terminal(owner, second)

    # The same session stopping the query that already completed is refused for its state, not
    # for authorization: the grant on "*" is in force.
    ended = _stop(team, first)
    too_late = ("error", "InvalidParameterException", "Query is already ended with Complete")
    assert ended == too_late, f"StopQuery on the completed query returned {ended!r}, " \
                              f"expected {too_late!r}"

    # The fresh query was either stopped while it ran or had already completed when the stop came.
    got = (outcome, final["status"])
    allowed = [(("ok", True), "Cancelled"), (too_late, "Complete")]
    assert got in allowed, f"StopQuery on '*' returned {outcome!r} and the query ended " \
                           f"{final['status']!r}, expected one of {allowed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
