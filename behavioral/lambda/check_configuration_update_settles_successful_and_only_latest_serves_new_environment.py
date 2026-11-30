"""configuration-update-settles-successful-and-only-latest-serves-new-environment."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'configuration-update-settles-successful-and-only-latest-serves-new-environment'
GROUP = 'function-state'
SERVICES = ['lambda']

_TAG = {"sim2real": "configuration-update-settles"}
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_SOURCE = (
    "import os\n\n"
    "def handler(event, context):\n"
    "    return {'greeting': os.environ.get('GREETING'), 'version': context.function_version}\n"
)
# The update in flight or already applied; Failed is never an acceptable start.
_UPDATE_STATUSES = ("InProgress", "Successful")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assumed" not in msg:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _settle(lam, name: str, field: str, want: str) -> dict:
    """Poll GetFunctionConfiguration until ``field`` reaches ``want``; a Failed value raises."""
    deadline = time.monotonic() + 180
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get(field) == want:
            return cfg
        if cfg.get(field) == "Failed":
            raise AssertionError(f"{field} became Failed: {cfg.get('StateReason') or cfg.get('LastUpdateStatusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} never reached {want!r}; last {cfg.get(field)!r}")
        time.sleep(2)


def _greet(lam, name: str, qualifier: str) -> dict:
    resp = lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier} failed: {resp['StatusCode']!r} {resp.get('FunctionError')!r} {body!r}"
    )
    return body


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """After UpdateFunctionConfiguration, LastUpdateStatus settles Successful with a new RevisionId,
    $LATEST serves the new environment, and a version published before the update keeps the old one.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-cfgupd-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-cfgupd-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    original, replacement = ctx.unique_name("hello-"), ctx.unique_name("howdy-")
    _create_with_role_retry(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=15, Tags=_TAG,
        Environment={"Variables": {"GREETING": original}},
    )
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    _settle(lam, fn, "State", "Active")
    published = lam.publish_version(FunctionName=fn, Description="sim2real before the update")
    before = _settle(lam, fn, "LastUpdateStatus", "Successful")

    started = lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"GREETING": replacement}},
        Description="sim2real after the update",
    )
    assert started["LastUpdateStatus"] in _UPDATE_STATUSES, (
        f"UpdateFunctionConfiguration answered LastUpdateStatus {started['LastUpdateStatus']!r}, not an in-flight or applied update"
    )
    after = _settle(lam, fn, "LastUpdateStatus", "Successful")
    assert after["State"] == "Active", f"the updated function reports State {after['State']!r}, expected 'Active'"
    assert after["RevisionId"] != before["RevisionId"], "the configuration update left RevisionId unchanged"
    assert after["Environment"]["Variables"] == {"GREETING": replacement}, (
        f"GetFunctionConfiguration shows environment {after['Environment']['Variables']!r}"
    )
    assert after["Description"] == "sim2real after the update", f"Description is {after['Description']!r}"

    latest = _greet(lam, fn, "$LATEST")
    assert latest == {"greeting": replacement, "version": "$LATEST"}, (
        f"$LATEST served {latest!r}, expected greeting {replacement!r}"
    )
    frozen = _greet(lam, fn, published["Version"])
    assert frozen == {"greeting": original, "version": published["Version"]}, (
        f"version {published['Version']} served {frozen!r}, expected its pre-update greeting {original!r}"
    )
    pinned = lam.get_function_configuration(FunctionName=fn, Qualifier=published["Version"])
    assert pinned["Environment"]["Variables"] == {"GREETING": original}, (
        f"the published version's configuration changed to {pinned['Environment']['Variables']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
