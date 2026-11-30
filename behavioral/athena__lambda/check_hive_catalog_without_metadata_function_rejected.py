"""hive-catalog-without-metadata-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hive-catalog-without-metadata-function-rejected"
GROUP = "data-catalog"
SERVICES = ["athena", "lambda"]

_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hms.py", "def entry(event, context):\n    return {'ok': True}\n")
    return buf.getvalue()


def _ignore_missing(undo, *codes: str):
    """Run ``undo()`` at cleanup; only the listed not-found codes are swallowed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _remove_catalog(athena, name: str) -> None:
    """Delete a catalog; Athena's not-found refusal for that name means nothing is left."""
    try:
        athena.delete_data_catalog(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != (
            "InvalidRequestException",
            f"DataCatalog {name} was not found",
        ):
            raise


def _reap_logs(logs, group: str, budget_s: float = 120.0) -> None:
    """Delete ``group`` until it stays absent for three reads in a row, else raise."""
    stop = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"{group!r} still reappears after {budget_s}s")
            time.sleep(2)


def _function(lam, name: str, role_arn: str) -> str:
    """Create the metastore function once its role can be assumed (bounded IAM wait)."""
    for n in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="hms.entry",
                Code={"ZipFile": _code_zip()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** n, 10))
    raise AssertionError("Lambda never accepted the new execution role")


def _refusal(fn):
    """The ``(code, message)`` ``fn`` is refused with; raise when it succeeds instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataCatalog of Type HIVE whose parameters omit metadata-function is refused and
    leaves no catalog; the same request naming the check's function reads back as HIVE with
    metadata-function and sdk-version, and that metadata-function resolves in Lambda.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_CreateDataCatalog.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    athena = ctx.client("athena")

    role = ctx.unique_name("sim2real-xsvc-hms-role-")
    fn = ctx.unique_name("sim2real-xsvc-hms-fn-")
    refused = ctx.unique_name("sim2real-xsvc-hive-bad-")
    accepted = ctx.unique_name("sim2real-xsvc-hive-ok-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_logs(logs, f"/aws/lambda/{fn}"))
    fn_arn = _function(lam, fn, role_arn)
    ctx.on_cleanup(
        _ignore_missing(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )

    ctx.on_cleanup(lambda: _remove_catalog(athena, refused))
    got = _refusal(
        lambda: athena.create_data_catalog(
            Name=refused,
            Type="HIVE",
            Parameters={"sdk-version": "1.0"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    want = (
        "InvalidRequestException",
        "Hive catalog parameter metadata-function is required, but not set.",
    )
    assert got == want, f"a HIVE catalog without metadata-function was refused with {got!r}"

    absent = _refusal(lambda: athena.get_data_catalog(Name=refused))
    assert absent == ("InvalidRequestException", f"DataCatalog {refused} was not found."), (
        f"after the refused create, reading the catalog gave {absent!r}"
    )

    ctx.on_cleanup(lambda: _remove_catalog(athena, accepted))
    athena.create_data_catalog(
        Name=accepted,
        Type="HIVE",
        Parameters={"sdk-version": "1.0", "metadata-function": fn_arn},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ok = athena.get_data_catalog(Name=accepted)["DataCatalog"]
    assert ok["Type"] == "HIVE", f"the control catalog reads back as Type {ok['Type']!r}"
    params = ok.get("Parameters") or {}
    assert sorted(params) == ["metadata-function", "sdk-version"], (
        f"the control catalog's parameters have keys {sorted(params)!r}"
    )
    assert params["sdk-version"] == "1.0", f"sdk-version read back as {params['sdk-version']!r}"
    assert params["metadata-function"] == fn_arn, (
        "the control catalog's metadata-function is not the function ARN it was given"
    )
    named = lam.get_function(FunctionName=params["metadata-function"])["Configuration"]
    assert named["FunctionName"] == fn, (
        f"the catalog's metadata-function resolves in Lambda to {named['FunctionName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
