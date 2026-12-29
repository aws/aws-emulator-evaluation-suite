"""list-groups-granted-on-one-group-arn-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-groups-granted-on-one-group-arn-denied"
GROUP = "authorization"
SERVICES = ["iam"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
# A denial may end with a pointer to its per-request authorization id, which appears twice.
_POINTER = re.compile(
    r"\. Go to https://\S+#/authorization-details/(\w+) for complete details, or call the "
    r"GetRequestAuthorizationDetails API with the following authorization id: \1$"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _grant(resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:ListGroups", "Resource": resource}],
    })


def _outcome(client, path: str):
    """``("ok", group names)`` or ``("refused", code, message)`` for ListGroups under ``path``."""
    try:
        page = client.list_groups(PathPrefix=path)
    except ClientError as exc:
        return ("refused", exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return ("ok", sorted(g["GroupName"] for g in page["Groups"]))


def _denial(got, user_arn: str, resource: str):
    """The AccessDenied ``got`` should be, naming ``resource``; a well-formed pointer is kept."""
    text = (
        f"User: {user_arn} is not authorized to perform: iam:ListGroups on resource: {resource} "
        "because no identity-based policy allows the iam:ListGroups action"
    )
    found = _POINTER.search(got[2]) if len(got) == 3 else None
    return ("refused", "AccessDenied", text + (found.group(0) if found else ""))


def _settle(ctx, read, done, what: str):
    """Read until ``done(answer)``: a policy change reaches enforcement a little after it returns."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, left - 30.0)
    answer = None
    for _ in range(25):
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    raise AssertionError(f"{what} never happened; last answer {answer!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGroups is authorized on the group path it lists, not on a group: an Allow on one
    group's ARN is denied naming group<PathPrefix>, while an Allow on "*" or that path lists it.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html
    """
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-lgscope-")
    path = f"/sim2real/{stem}/"

    group = iam.create_group(GroupName=f"{stem}-g", Path=path)["Group"]
    ctx.on_cleanup(_teardown(lambda n=group["GroupName"]: iam.delete_group(GroupName=n),
                             "NoSuchEntity"))
    user = iam.create_user(UserName=f"{stem}-u", Tags=_TAG)["User"]
    ctx.on_cleanup(_teardown(lambda n=user["UserName"]: iam.delete_user(UserName=n),
                             "NoSuchEntity"))
    iam.put_user_policy(UserName=user["UserName"], PolicyName="list", PolicyDocument=_grant("*"))
    ctx.on_cleanup(_teardown(
        lambda n=user["UserName"]: iam.delete_user_policy(UserName=n, PolicyName="list"),
        "NoSuchEntity",
    ))
    key = iam.create_access_key(UserName=user["UserName"])["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda n=user["UserName"], k=key["AccessKeyId"]: iam.delete_access_key(
            UserName=n, AccessKeyId=k),
        "NoSuchEntity",
    ))
    caller = ctx.client("iam", creds={"aws_access_key_id": key["AccessKeyId"],
                                      "aws_secret_access_key": key["SecretAccessKey"]})
    listed = ("ok", [group["GroupName"]])

    got = _settle(ctx, lambda: _outcome(caller, path), lambda a: a == listed,
                  "ListGroups under an Allow on '*' listing the group")
    assert got == listed, f"under Resource '*' ListGroups answered {got!r}"

    iam.put_user_policy(UserName=user["UserName"], PolicyName="list",
                        PolicyDocument=_grant(group["Arn"]))
    got = _settle(ctx, lambda: _outcome(caller, path), lambda a: a[0] == "refused",
                  "ListGroups being refused under an Allow on one group ARN")
    want = _denial(got, user["Arn"], f"arn:aws:iam::{ctx.account}:group{path}")
    assert got == want, f"under an Allow on the group's ARN ListGroups answered {got!r}"

    iam.put_user_policy(UserName=user["UserName"], PolicyName="list",
                        PolicyDocument=_grant(f"arn:aws:iam::{ctx.account}:group{path}*"))
    got = _settle(ctx, lambda: _outcome(caller, path), lambda a: a == listed,
                  "ListGroups listing the group under an Allow on its path prefix")
    assert got == listed, f"under an Allow on the path prefix ListGroups answered {got!r}"

    iam.put_user_policy(UserName=user["UserName"], PolicyName="list", PolicyDocument=_grant("*"))
    got = _settle(ctx, lambda: _outcome(caller, path), lambda a: a == listed,
                  "ListGroups listing the group again under an Allow on '*'")
    assert got == listed, f"after restoring Resource '*' ListGroups answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
