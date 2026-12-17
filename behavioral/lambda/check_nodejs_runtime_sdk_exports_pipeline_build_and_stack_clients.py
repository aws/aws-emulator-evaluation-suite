"""nodejs-runtime-sdk-exports-pipeline-build-and-stack-clients."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-runtime-sdk-exports-pipeline-build-and-stack-clients"
GROUP = "runtime"
SERVICES = ["lambda"]

# The package ships only this module, so every import resolves to the runtime's own SDK.
_SRC = """\
import * as pipeline from '@aws-sdk/client-codepipeline';
import * as build from '@aws-sdk/client-codebuild';
import * as stacks from '@aws-sdk/client-cloudformation';

const kinds = (mod, names) => Object.fromEntries(names.map((n) => [n, typeof mod[n]]));

export const handler = async (event) => {
  const job = new pipeline.PutJobSuccessResultCommand({ jobId: event.job });
  const stack = new stacks.CreateStackCommand({ StackName: event.stack });
  return {
    codepipeline: kinds(pipeline, ['CodePipelineClient', 'CodePipeline',
      'PutJobSuccessResultCommand', 'CodepipelineClient']),
    codebuild: kinds(build, ['CodeBuildClient', 'CodebuildClient']),
    cloudformation: kinds(stacks, ['CloudFormationClient', 'CreateStackCommand',
      'CloudformationClient']),
    aggregateMethod: typeof pipeline.CodePipeline.prototype.putJobSuccessResult,
    jobInput: job.input.jobId,
    stackInput: stack.input.StackName,
  };
};
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_ARN = re.compile(r"^arn:[a-z-]+:iam::\d{12}:role/sim2real-sdkx-[0-9a-f]{12}$")
_EXPECTED = {
    "codepipeline": {"CodePipelineClient": "function", "CodePipeline": "function",
                     "PutJobSuccessResultCommand": "function", "CodepipelineClient": "undefined"},
    "codebuild": {"CodeBuildClient": "function", "CodebuildClient": "undefined"},
    "cloudformation": {"CloudFormationClient": "function", "CreateStackCommand": "function",
                       "CloudformationClient": "undefined"},
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", source)
    return buf.getvalue()


def _remove_function(lam, name: str, budget_s: float = 60.0) -> None:
    """Delete the function and wait until a read says it no longer exists."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function_configuration(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still present {budget_s}s after delete")
        time.sleep(2)


def _deploy(ctx, lam, role_arn: str, runtime: str) -> str:
    name = ctx.unique_name("sim2real-sdkx-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _package(_SRC)}, MemorySize=256, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # IAM has not yet propagated the new role to Lambda.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=name: _remove_function(lam, n))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On nodejs22.x and nodejs24.x an ES module with no bundled SDK imports the runtime's
    CodePipeline, CodeBuild and CloudFormation clients under their exact export names.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-sdkx-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"

    for runtime in ("nodejs22.x", "nodejs24.x"):
        fn = _deploy(ctx, lam, role_arn, runtime)
        conf = lam.get_function_configuration(FunctionName=fn)
        assert conf["Runtime"] == runtime, f"function runs {conf['Runtime']!r}, expected {runtime!r}"

        job = ctx.unique_name("job-")
        stack = ctx.unique_name("stack-")
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"job": job, "stack": stack}).encode())
        raw = resp["Payload"].read()
        assert resp["StatusCode"] == 200, f"{runtime}: invoke status {resp['StatusCode']!r}"
        assert "FunctionError" not in resp, f"{runtime}: the import failed: {raw[:400]!r}"
        body = json.loads(raw)
        for pkg, want in _EXPECTED.items():
            assert body[pkg] == want, f"{runtime}: {pkg} export kinds {body[pkg]!r}, expected {want!r}"
        assert body["aggregateMethod"] == "function", (
            f"{runtime}: CodePipeline has no putJobSuccessResult method: {body['aggregateMethod']!r}"
        )
        assert body["jobInput"] == job and body["stackInput"] == stack, (
            f"{runtime}: commands did not keep their input: {body['jobInput']!r}, {body['stackInput']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
