"""list-system-table-statuses-scoped-to-table-all-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-system-table-statuses-scoped-to-table-all-denied"
GROUP = "authorization"
SERVICES = ["athena", "iam"]

_POLICY = "system-table-listing"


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


def _grant(iam, role: str, listing: str) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "athena:ListSystemTableStatuses",
                       "Resource": listing}],
    }))


def _statuses(athena) -> list[tuple[str, bool]]:
    items, token = [], None
    while True:
        page = athena.list_system_table_statuses(**({"NextToken": token} if token else {}))
        items += [(i["TableName"], i["Enabled"]) for i in page["Items"]]
        token = page.get("NextToken")
        if not token:
            return sorted(items)


def _role_session(ctx, sts, role_arn: str, name: str):
    """An Athena client on a new session of the role; retries while its trust propagates."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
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


def _listing(athena):
    """``("ok", items)`` or ``(code, message)`` for one listing."""
    try:
        return "ok", _statuses(athena)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _settle(ctx, sts, role_arn: str, tag: str, done) -> tuple:
    """List on fresh role sessions until ``done(answer)``: a changed policy takes effect."""
    for attempt in range(10):
        answer = _listing(_role_session(ctx, sts, role_arn, f"{tag}-{attempt}"))
        if done(answer) or attempt == 9:
            return answer
        time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSystemTableStatuses authorizes on the system-table/* resource: a role allowed there can
    list, the same grant narrowed to system-table/ALL is denied, and widening it again restores it.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/athena-system-tables.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    prefix = f"arn:aws:athena:{ctx.region}:{ctx.account}:system-table"

    role = ctx.unique_name("sim2real-xsvc-systab-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant(iam, role, f"{prefix}/*")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))
    own = _statuses(ctx.client("athena"))

    allowed = _settle(ctx, sts, role_arn, "wide", lambda a: a[0] == "ok")
    assert allowed == ("ok", own), (
        f"with a system-table/* grant the role got {allowed!r}; the principal lists {own!r}"
    )

    # Narrowed: a session still on the earlier grant would list, so only the narrowing denies.
    _grant(iam, role, f"{prefix}/ALL")
    denied = _settle(ctx, sts, role_arn, "narrow", lambda a: a[0] != "ok")
    want = ("AccessDeniedException",
            "You are not authorized to perform: athena:ListSystemTableStatuses on the resource. "
            "After your AWS administrator or you have updated your permissions, please try again.")
    assert denied == want, f"with only a system-table/ALL grant: expected {want!r}, got {denied!r}"

    _grant(iam, role, f"{prefix}/*")
    restored = _settle(ctx, sts, role_arn, "again", lambda a: a[0] == "ok")
    assert restored == ("ok", own), f"the widened grant again gave {restored!r}, expected {own!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
