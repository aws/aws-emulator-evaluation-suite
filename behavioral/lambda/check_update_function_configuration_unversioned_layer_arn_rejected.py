"""update-function-configuration-unversioned-layer-arn-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-configuration-unversioned-layer-arn-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAYERS_PATTERN = (
    "((arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\\d{1}"
    ":\\d{12}:layer:[a-zA-Z0-9-_]+:[0-9]+)|(arn:[a-zA-Z0-9-]+:lambda:::awslayer:[a-zA-Z0-9-_]+))"
)


def _zip(name: str, body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 40.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of a refused call; a success raises naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _settled(lam, fn: str, budget_s: float = 120.0) -> dict:
    """The function's configuration once it is Active and its last update has finished."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in ("Successful", "Failed"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function never settled: State={cfg.get('State')!r} "
                f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}"
            )
        time.sleep(2)


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-ulayer-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY),
                             "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    code = _zip("app.py", "def handler(event, context):\n    return {'ok': True}\n")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": code}, Timeout=10, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            # A new execution role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    raise AssertionError("the execution role never became assumable by Lambda")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """UpdateFunctionConfiguration refuses a layer ARN that names no version and leaves the
    function's layers untouched, while the same ARN with its version attaches the layer.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionConfiguration.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    layer_name = ctx.unique_name("sim2real-ulayer-")
    published = lam.publish_layer_version(
        LayerName=layer_name,
        Content={"ZipFile": _zip("python/marker.py", "VALUE = 'layer'\n")},
        CompatibleRuntimes=["python3.13"],
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_layer_version(LayerName=layer_name, VersionNumber=version),
        "ResourceNotFoundException"))
    versioned_arn = published["LayerVersionArn"]
    unversioned_arn = published["LayerArn"]
    assert versioned_arn == f"{unversioned_arn}:{version}", (
        f"LayerVersionArn {versioned_arn!r} is not LayerArn {unversioned_arn!r} plus :{version}"
    )

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-ulayer-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    before = _settled(lam, fn)
    assert before.get("Layers", []) == [], f"a new function already lists layers {before['Layers']!r}"

    code, message = _refusal(lambda: lam.update_function_configuration(FunctionName=fn,
                                                                       Layers=[unversioned_arn]))
    assert code == "ValidationException", (
        f"an unversioned layer ARN answered code {code!r}, expected 'ValidationException'"
    )
    head = "1 validation error detected: Value '["
    tail = (
        "]' at 'layers' failed to satisfy constraint: Member must satisfy constraint: [Member "
        "must have length less than or equal to 2048, Member must have length greater than or "
        "equal to 1, Member must satisfy regular expression pattern: "
        f"{_LAYERS_PATTERN}, Member must not be null]"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"the refusal message {message!r} is not {head!r} + the refused list + {tail!r}"
    )
    assert unversioned_arn in message[len(head):-len(tail)], (
        "the refusal message does not echo the refused layer ARN between its fixed parts"
    )

    after_refusal = _settled(lam, fn)
    assert after_refusal.get("Layers", []) == [], (
        f"the refused update still attached layers {after_refusal.get('Layers')!r}"
    )
    assert after_refusal["RevisionId"] == before["RevisionId"], (
        f"the refused update changed RevisionId from {before['RevisionId']!r} "
        f"to {after_refusal['RevisionId']!r}"
    )

    lam.update_function_configuration(FunctionName=fn, Layers=[versioned_arn])
    attached = _settled(lam, fn)
    assert attached["LastUpdateStatus"] == "Successful", (
        f"the versioned layer update ended {attached['LastUpdateStatus']!r}"
    )
    arns = [layer["Arn"] for layer in attached.get("Layers", [])]
    assert arns == [versioned_arn], f"after attaching {versioned_arn!r} the function lists {arns!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
