"""delete-group-policy-naming-the-arn-without-its-id-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-group-policy-naming-the-arn-without-its-id-denied"
GROUP = "resource-permissions"
SERVICES = ["iam", "xray"]

_POLICY = "group-scope"
_GROUP_ARN = r"arn:aws[a-z-]*:xray:{region}:{account}:group/{name}/[A-Za-z0-9]+"


def _denial(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError ``fn`` must raise; returning normally fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _undo(fn, *gone_codes: str):
    """Teardown calling ``fn``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _undo_group(xray, name: str):
    """Teardown deleting group ``name``; only X-Ray's group-not-found answer counts as gone."""

    def call() -> None:
        try:
            xray.delete_group(GroupName=name)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidRequestException", "Group not found"):
                raise

    return call


def _once_propagated(fn, *retry_codes: str):
    """``fn()``, retried with backoff while a fresh key or policy answers one of ``retry_codes``."""
    wait = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError("retry loop ended without a result")


def _policy(*statements: tuple[list[str], str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": resource}
            for actions, resource in statements
        ],
    })


def _until_gone(xray, name: str) -> tuple[str, str]:
    """GetGroup's refusal once a deleted group stops resolving (bounded poll)."""
    deadline = time.monotonic() + 60
    while True:
        try:
            xray.get_group(GroupName=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still resolves 60 s after its DeleteGroup")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy authorizes xray:DeleteGroup on group/<name>/* or the exact group ARN with
    its unique id; group/<name> without the id grants nothing, so the delete is AccessDenied.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/security_iam_service-with-iam.html
    """
    xray = ctx.client("xray")
    iam = ctx.client("iam")
    wild_name = ctx.unique_name("sim2real-xgw-")
    bare_name = ctx.unique_name("sim2real-xgb-")
    exact_name = ctx.unique_name("sim2real-xge-")

    arns = {}
    for name in (wild_name, bare_name, exact_name):
        arns[name] = xray.create_group(
            GroupName=name, FilterExpression=f'service("{name}")',
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Group"]["GroupARN"]
        ctx.on_cleanup(_undo_group(xray, name))
    for name, arn in arns.items():
        pattern = _GROUP_ARN.format(region=re.escape(ctx.region), account=ctx.account,
                                    name=re.escape(name))
        assert re.fullmatch(pattern, arn), (
            f"group ARN of length {len(arn)} is not arn:...:group/<name>/<id>"
        )
    wild_resource = f"{arns[wild_name].rsplit('/', 1)[0]}/*"
    bare_without_id = arns[bare_name].rsplit("/", 1)[0]

    user = ctx.unique_name("sim2real-xsvc-xgu-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "User"]["Arn"]
    ctx.on_cleanup(_undo(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    actions = ["xray:GetGroup", "xray:DeleteGroup"]
    document = _policy(
        (actions, wild_resource), (actions, bare_without_id), (actions, arns[exact_name])
    )
    iam.put_user_policy(UserName=user, PolicyName=_POLICY, PolicyDocument=document)
    ctx.on_cleanup(_undo(lambda u=user: iam.delete_user_policy(UserName=u, PolicyName=_POLICY),
                         "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(_undo(
        lambda u=user, k=key["AccessKeyId"]: iam.delete_access_key(UserName=u, AccessKeyId=k),
        "NoSuchEntity",
    ))
    scoped = ctx.client("xray", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    # Positive controls: the wildcard over the unique id authorizes a read, and the exact ARN
    # with its id authorizes a delete, once the new key and policy are effective.
    seen = _once_propagated(lambda: scoped.get_group(GroupName=wild_name),
                            "UnrecognizedClientException", "AccessDeniedException")
    assert seen["Group"]["GroupARN"] == arns[wild_name], (
        f"scoped GetGroup returned {seen['Group']!r}"
    )
    _once_propagated(lambda: scoped.delete_group(GroupName=exact_name), "AccessDeniedException")
    gone = _until_gone(xray, exact_name)
    assert gone == ("InvalidRequestException", "Group not found"), (
        f"GetGroup after the exact-ARN-authorized delete gave {gone!r}"
    )

    got = _denial(lambda: scoped.delete_group(GroupName=bare_name))
    assert got == ("AccessDeniedException", (
        f"User: {user_arn} is not authorized to perform: xray:DeleteGroup on resource: {bare_name} "
        "because no identity-based policy allows the xray:DeleteGroup action"
    )), f"DeleteGroup under a Resource naming the group without its id gave {got!r}"
    kept = xray.get_group(GroupName=bare_name)["Group"]
    assert kept["GroupARN"] == arns[bare_name], f"the refused delete left the group as {kept!r}"

    scoped.delete_group(GroupName=wild_name)
    gone = _until_gone(xray, wild_name)
    assert gone == ("InvalidRequestException", "Group not found"), (
        f"GetGroup after the wildcard-authorized delete gave {gone!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
