"""get-resource-policy-reads-each-qualifier-arn-as-its-own-policy."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-policy-reads-each-qualifier-arn-as-its-own-policy"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Tags={"sim2real": CHECK},
            )
            return made["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # role propagation
    raise AssertionError("unreachable")


def _settled(lam, name: str, budget_s: float = 120.0) -> None:
    """Poll until the function is Active and its last update finished."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function never settled: State={cfg.get('State')!r} "
                f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}"
            )
        time.sleep(1)


def _statement(sid: str, resource: str, account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Resource": resource,
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _sids(policy_text: str) -> list:
    return sorted(s["Sid"] for s in json.loads(policy_text)["Statement"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResourcePolicy answers the unqualified, version and alias ARN each with the policy put on
    that ARN alone, GetPolicy with the same qualifier agrees, and deleting the alias's leaves the rest.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-rp-qual-")
    role = ctx.unique_name("sim2real-rp-qual-role-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    base_arn = _make_function(lam, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settled(lam, name)

    version = lam.publish_version(FunctionName=name)["Version"]
    assert re.fullmatch(r"[1-9][0-9]*", version), f"PublishVersion returned Version {version!r}"
    alias = lam.create_alias(FunctionName=name, Name="live", FunctionVersion=version)
    version_arn = f"{base_arn}:{version}"
    alias_arn = alias["AliasArn"]
    assert alias_arn == f"{base_arn}:live", f"alias ARN {alias_arn!r} is not the function ARN + ':live'"

    wanted = {base_arn: "WholeFunction", version_arn: "PinnedVersion", alias_arn: "LiveAlias"}
    revisions = {}
    for arn, sid in wanted.items():
        put = lam.put_resource_policy(ResourceArn=arn, Policy=_statement(sid, arn, ctx.account))
        revisions[arn] = put["RevisionId"]
        ctx.on_cleanup(_teardown(lambda a=arn: lam.delete_resource_policy(ResourceArn=a),
                                 "ResourceNotFoundException"))

    for arn, sid in wanted.items():
        got = lam.get_resource_policy(ResourceArn=arn)
        assert _sids(got["Policy"]) == [sid], (
            f"GetResourcePolicy on the {sid} ARN returned statements {_sids(got['Policy'])!r}, "
            f"expected only [{sid!r}]"
        )
        assert got["RevisionId"] == revisions[arn], (
            f"{sid}: RevisionId {got['RevisionId']!r} differs from the one PutResourcePolicy returned "
            f"{revisions[arn]!r}"
        )

    legacy = {
        "WholeFunction": lam.get_policy(FunctionName=name),
        "PinnedVersion": lam.get_policy(FunctionName=name, Qualifier=version),
        "LiveAlias": lam.get_policy(FunctionName=name, Qualifier="live"),
    }
    for sid, resp in legacy.items():
        assert _sids(resp["Policy"]) == [sid], (
            f"GetPolicy for the {sid} qualifier returned statements {_sids(resp['Policy'])!r}, "
            f"expected only [{sid!r}]"
        )

    lam.delete_resource_policy(ResourceArn=alias_arn)
    try:
        leftover = lam.get_resource_policy(ResourceArn=alias_arn)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the alias policy still reads after its delete: {leftover['Policy']!r}")
    assert err == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading the deleted alias policy answered {err!r}"
    )
    for arn in (base_arn, version_arn):
        kept = lam.get_resource_policy(ResourceArn=arn)
        assert _sids(kept["Policy"]) == [wanted[arn]], (
            f"deleting the alias policy changed the {wanted[arn]} policy to {_sids(kept['Policy'])!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
