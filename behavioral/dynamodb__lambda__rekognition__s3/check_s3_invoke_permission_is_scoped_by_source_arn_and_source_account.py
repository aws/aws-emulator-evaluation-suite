"""s3-invoke-permission-is-scoped-by-source-arn-and-source-account."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "s3-invoke-permission-is-scoped-by-source-arn-and-source-account"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_ROLE_ASSUMABLE_DEADLINE_S = 600
_STUB = "exports.handler = async () => { return; };\n"


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddPermission for the S3 service principal materialises a resource policy whose Condition
    block carries ArnLike on the source ARN and StringEquals on the source account as a second,
    distinct operator in the same nested block, and removing the last statement deletes the policy.
    """
    lam = ctx.client("lambda")
    account = ctx.client("sts").get_caller_identity()["Account"]
    bucket = ctx.unique_name("sim2real-scn-images-")
    fn = _function(ctx, lam)

    assert _policy(lam, fn) is None, (
        f"a function with no resource policy raises ResourceNotFoundException on GetPolicy rather "
        f"than returning an empty document; GetPolicy returned {_policy(lam, fn)!r}"
    )

    added = lam.add_permission(
        FunctionName=fn, StatementId="sim2real-s3-invoke", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke"))
    inline = json.loads(added["Statement"])
    assert inline["Sid"] == "sim2real-s3-invoke", (
        f"AddPermission echoes the statement it created, with the caller's Sid; got {inline!r}"
    )

    policy = _policy(lam, fn)
    assert policy is not None, "GetPolicy must return a document once a statement exists"
    statements = policy["Statement"]
    assert len(statements) == 1, (
        f"exactly one statement was added; the policy holds {statements!r}"
    )
    st = statements[0]
    assert st["Effect"] == "Allow" and st["Action"] == "lambda:InvokeFunction", (
        f"the declared effect and action must survive; got {(st['Effect'], st['Action'])!r}"
    )
    assert st["Principal"] == {"Service": "s3.amazonaws.com"}, (
        f"a service principal round-trips as a nested map, not a bare string; got "
        f"{st['Principal']!r}"
    )
    assert st["Condition"]["ArnLike"]["AWS:SourceArn"] == f"arn:aws:s3:::{bucket}", (
        f"SourceArn becomes an ArnLike condition on the bucket ARN; got {st.get('Condition')!r}"
    )
    assert st["Condition"]["StringEquals"]["AWS:SourceAccount"] == account, (
        f"SourceAccount becomes a StringEquals condition, a SECOND operator in the same nested "
        f"block; got {st.get('Condition')!r}"
    )
    assert st["Resource"].endswith(f"function:{fn}"), (
        f"the statement's Resource names the function it was attached to; got {st['Resource']!r}"
    )

    # The statement id is unique within the policy: re-adding it is rejected.
    code, message = _error(lambda: lam.add_permission(
        FunctionName=fn, StatementId="sim2real-s3-invoke", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account))
    assert (code, message) == ("ResourceConflictException", (
        "The statement id (sim2real-s3-invoke) provided already exists. Please provide a new "
        "statement id, or remove the existing statement."
    )), f"a duplicate statement id is rejected with the exact conflict message; got {(code, message)!r}"
    assert len(_policy(lam, fn)["Statement"]) == 1, (
        f"the rejected duplicate must not add a second statement; the policy holds "
        f"{_policy(lam, fn)['Statement']!r}"
    )

    # A DIFFERENT id is accepted, so the rejection is about the id and not about the principal.
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke-2",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke-2"))
    assert sorted(s["Sid"] for s in _policy(lam, fn)["Statement"]) == \
        ["sim2real-s3-invoke", "sim2real-s3-invoke-2"], (
        f"two distinct ids coexist; got {[s['Sid'] for s in _policy(lam, fn)['Statement']]!r}"
    )

    # Removing the LAST statement deletes the policy rather than leaving an empty document.
    lam.remove_permission(FunctionName=fn, StatementId="sim2real-s3-invoke-2")
    lam.remove_permission(FunctionName=fn, StatementId="sim2real-s3-invoke")
    gone = _poll(lambda: _policy(lam, fn), lambda p: p is None,
                 description=f"the resource policy on {fn} was deleted with its last statement")
    assert gone is None, (
        f"removing every statement deletes the policy; GetPolicy still returns {gone!r}"
    )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """Run *fn*, which AWS must refuse; return the refusal's (code, message)."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded with {result!r}")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _policy(lam, fn: str) -> dict | None:
    """The function's resource policy, or None when it has none.

    None rather than {} deliberately: "no policy" is an ABSENCE that Lambda signals with an error, and
    flattening it to an empty document would make the absence unassertable.
    """
    from botocore.exceptions import ClientError

    try:
        return json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove(ctx, fn: str, sid: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").remove_permission(FunctionName=fn, StatementId=sid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _zipped(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.js", date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _function(ctx, lam) -> str:
    """A stub function plus its execution role, with the bounded retry a fresh role needs."""
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-rekrole-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=role))
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-scn-rekfn-")
    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(FunctionName=fn, Runtime="nodejs22.x", Role=arn,
                                Handler="index.handler", Code={"ZipFile": _zipped(_STUB)},
                                Timeout=60, Tags={"sim2real": "reference-architectures"})
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValueException":
                raise
            time.sleep(5)
    else:
        raise AssertionError(
            f"Lambda never accepted the freshly created role within "
            f"{_ROLE_ASSUMABLE_DEADLINE_S}s; last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _drop_function(ctx, fn))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn


def _drop_function(ctx, fn: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
