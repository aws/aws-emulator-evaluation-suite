"""lambda-import-component-takes-function-name-and-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-import-component-takes-function-name-and-version"
GROUP = "lambda-import"
SERVICES = ["greengrassv2", "iam", "lambda"]

_HANDLER_SOURCE = "def handler(event, context):\n    return {'seen': sorted(event)}\n"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER_SOURCE)
    return buf.getvalue()


def _function_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-ggfn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.11", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=7, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_component(gg, arn: str, budget_s: float, cap_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = gg.describe_component(arn=arn)
        state = desc["status"]["componentState"]
        if state in ("DEPLOYABLE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"component stayed {state!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"component stayed {state!r} for {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Importing a published Lambda version as a Greengrass component names it after the
    function and versions it as <function version>.0.0, with a deployable recipe.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_LambdaFunctionRecipeSource.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    gg = ctx.client("greengrassv2")
    logs = ctx.client("logs")

    role_arn = _function_role(ctx, iam)
    fn = ctx.unique_name("sim2real-xsvc-ggfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    first = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_configuration(FunctionName=fn, Description="second published version")
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second = lam.publish_version(FunctionName=fn)
    assert second["Version"] != first, f"both publishes returned version {first!r}"
    version_arn = second["FunctionArn"]

    created = gg.create_component_version(
        lambdaFunction={"lambdaArn": version_arn}, tags={"sim2real": CHECK})
    comp_arn = created["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=comp_arn),
                             "ResourceNotFoundException"))
    expected_version = f"{second['Version']}.0.0"
    assert created["componentName"] == fn, (
        f"component name {created['componentName']!r}, expected the function name {fn!r}")
    assert created["componentVersion"] == expected_version, (
        f"component version {created['componentVersion']!r}, expected {expected_version!r}")

    desc = _wait_component(gg, comp_arn, _budget_s(ctx, 240.0, 60), 240.0)
    assert desc["status"]["componentState"] == "DEPLOYABLE", (
        f"imported component ended {desc['status']!r}")

    published = lam.get_function_configuration(FunctionName=fn, Qualifier=second["Version"])
    recipe = json.loads(gg.get_component(arn=comp_arn, recipeOutputFormat="JSON")["recipe"])
    assert (recipe["ComponentName"], recipe["ComponentVersion"]) == (fn, expected_version), (
        f"recipe names {recipe['ComponentName']!r} {recipe['ComponentVersion']!r}")
    assert recipe["ComponentType"] == "aws.greengrass.lambda", (
        f"recipe type {recipe['ComponentType']!r}")
    assert recipe["ComponentSource"] == version_arn, (
        "recipe source is not the imported version's ARN "
        f"(ends {recipe['ComponentSource'].rsplit(':', 1)[-1]!r})")
    assert recipe["ComponentDescription"] == published["Description"], (
        f"recipe description {recipe['ComponentDescription']!r}, "
        f"version description {published['Description']!r}")
    env = recipe["Lifecycle"]["setenv"]
    assert (env["AWS_GREENGRASS_LAMBDA_FUNCTION_HANDLER"], env["AWS_GREENGRASS_LAMBDA_RUNTIME"]) == (
        published["Handler"], published["Runtime"]), (
        f"recipe handler/runtime {env['AWS_GREENGRASS_LAMBDA_FUNCTION_HANDLER']!r} "
        f"{env['AWS_GREENGRASS_LAMBDA_RUNTIME']!r}, function has {published['Handler']!r} "
        f"{published['Runtime']!r}")
    artifacts = [a for m in recipe["Manifests"] for a in m["Artifacts"]]
    assert [(a["Algorithm"], a["Digest"]) for a in artifacts] == [
        ("SHA-256", published["CodeSha256"])], (
        f"recipe artifacts {artifacts!r} do not carry the package digest "
        f"{published['CodeSha256']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
