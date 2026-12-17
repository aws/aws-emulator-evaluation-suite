"""hooks-see-alias-serve-old-version-before-and-new-after-traffic-shift."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hooks-see-alias-serve-old-version-before-and-new-after-traffic-shift"
GROUP = "lifecycle-hooks"
SERVICES = ["codedeploy", "lambda"]

_LIVE = "live"
_FINISHED = {"Succeeded", "Failed", "Stopped"}
_DEPLOYMENT_ID = re.compile(r"d-[A-Z0-9]{9}")
# A hook execution id is an opaque standard-base64 token.
_EXECUTION_ID = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")

# Each published version answers with the generation number written into its code.
_APP_CODE = "def handler(event, context):\n    return {'generation': %d}\n"

# The hook invokes the alias under deployment, then reports Succeeded under its own role. The
# alias's function name reaches it as an environment variable.
_HOOK_CODE = """import json
import os
import time
import boto3
from botocore.exceptions import ClientError


def handler(event, context):
    out = {'deployment': event.get('DeploymentId'),
           'execution': event.get('LifecycleEventHookExecutionId')}
    for attempt in range(6):
        try:
            served = boto3.client('lambda').invoke(FunctionName=os.environ['TARGET'],
                                                   Qualifier='live')
            out['generation'] = json.loads(served['Payload'].read()).get('generation')
            break
        except ClientError as exc:
            # A just-granted role policy can still be refused while IAM propagates it.
            out['generation'] = exc.response['Error']['Code']
            if out['generation'] != 'AccessDeniedException':
                break
            time.sleep(2 ** attempt)
    client = boto3.client('codedeploy')
    for attempt in range(6):
        try:
            client.put_lifecycle_event_hook_execution_status(
                deploymentId=out['deployment'],
                lifecycleEventHookExecutionId=out['execution'],
                status='Succeeded')
            out['answer'] = 'accepted'
            break
        except ClientError as exc:
            # A just-granted role policy can still be refused while IAM propagates it.
            out['answer'] = exc.response['Error']['Code']
            if out['answer'] != 'AccessDeniedException':
                break
            time.sleep(2 ** attempt)
    print('HOOKREPORT ' + json.dumps(out))
    return {'done': True}
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=8, interval_s=3.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    A stream buffered by the last invocation can recreate the group after a delete.
    """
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _package(source):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("index.py", source)
    return raw.getvalue()


def _make_role(ctx, iam, prefix, service, statements):
    """A role ``service`` may assume, with one inline policy holding ``statements``."""
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="grants", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="grants"),
                             "NoSuchEntity"))
    return role, arn


def _wait_ready(lam, name):
    deadline = time.monotonic() + 120
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf.get("State") == "Active" and conf.get("LastUpdateStatus") == "Successful":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function never became ready: state {conf.get('State')!r}, "
                                 f"last update {conf.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _make_function(ctx, lam, logs, name, role_arn, source, env=None):
    """Create ``name``, retrying while Lambda cannot yet assume a freshly made role."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    attempt = 0
    while True:
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _package(source)},
                                Timeout=180, Environment={"Variables": env or {}},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_ready(lam, name)


def _generation(lam, name):
    out = lam.invoke(FunctionName=name, Qualifier=_LIVE)
    assert "FunctionError" not in out, f"invoking the alias failed: {out.get('FunctionError')!r}"
    return json.loads(out["Payload"].read())["generation"]


def _deployment_status(cd, deployment_id):
    return cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]


def _wait_finished(cd, deployment_id, budget_s=300.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = _deployment_status(cd, deployment_id)
        if status in _FINISHED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the deployment had not finished after {budget_s}s: {status!r}")
        time.sleep(2)


def _stop_if_running(cd, deployment_id):
    """Stop the deployment unless it already finished, then wait for it to finish."""
    try:
        cd.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
            raise
    _wait_finished(cd, deployment_id, budget_s=120.0)


def _hook_report(logs, hook, deployment_id, budget_s=240.0):
    """The HOOKREPORT line the hook printed for ``deployment_id``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=f"/aws/lambda/{hook}", filterPattern='"HOOKREPORT"')
            for page in pages:
                for event in page["events"]:
                    body = json.loads(event["message"].split("HOOKREPORT ", 1)[1])
                    if body.get("deployment") == deployment_id:
                        return body
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the hook printed no report for the deployment in {budget_s}s")
        time.sleep(2)


def _hook_event_status(cd, deployment_id, event_name):
    targets = []
    for page in cd.get_paginator("list_deployment_targets").paginate(deploymentId=deployment_id):
        targets.extend(page["targetIds"])
    assert len(targets) == 1, f"a one-function deployment listed {len(targets)} targets"
    found = cd.batch_get_deployment_targets(deploymentId=deployment_id, targetIds=targets)
    events = found["deploymentTargets"][0]["lambdaTarget"]["lifecycleEvents"]
    by_name = {e["lifecycleEventName"]: e["status"] for e in events}
    assert event_name in by_name, f"no {event_name} event among {sorted(by_name)!r}"
    return by_name[event_name]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A BeforeAllowTraffic hook invoking the alias is served the old version and an
    AfterAllowTraffic hook the new one, because traffic shifts between the two; each hook's own
    Succeeded report lets the deployment finish.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/reference-appspec-file-structure-hooks.html
    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/tutorial-lambda-sam-template.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cd = ctx.client("codedeploy")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
    app_fn = ctx.unique_name("sim2real-xsvc-target-")
    before = ctx.unique_name("sim2real-xsvc-pre-")
    after = ctx.unique_name("sim2real-xsvc-post-")
    app = ctx.unique_name("sim2real-xsvc-cdapp-")
    dg = ctx.unique_name("sim2real-xsvc-cddg-")
    log_grant = {"Effect": "Allow",
                 "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{n}:*"
                              for n in (app_fn, before, after)]}

    _, hook_role_arn = _make_role(ctx, iam, "sim2real-xsvc-hooks-", "lambda.amazonaws.com", [
        log_grant,
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [fn_arn + app_fn + ":" + _LIVE]},
        {"Effect": "Allow", "Action": "codedeploy:PutLifecycleEventHookExecutionStatus",
         "Resource": f"arn:aws:codedeploy:{ctx.region}:{ctx.account}:deploymentgroup:{app}/{dg}"}])
    _, app_role_arn = _make_role(ctx, iam, "sim2real-xsvc-target-", "lambda.amazonaws.com",
                                 [log_grant])
    _, deployer_arn = _make_role(ctx, iam, "sim2real-xsvc-deployer-", "codedeploy.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                    "lambda:GetProvisionedConcurrencyConfig"],
         "Resource": [fn_arn + app_fn, fn_arn + app_fn + ":*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [fn_arn + n for n in (before, after)]
         + [fn_arn + n + ":*" for n in (before, after)]}])

    for hook in (before, after):
        _make_function(ctx, lam, logs, hook, hook_role_arn, _HOOK_CODE, env={"TARGET": app_fn})
    _make_function(ctx, lam, logs, app_fn, app_role_arn, _APP_CODE % 1)
    first = lam.publish_version(FunctionName=app_fn)["Version"]
    lam.update_function_code(FunctionName=app_fn, ZipFile=_package(_APP_CODE % 2))
    _wait_ready(lam, app_fn)
    second = lam.publish_version(FunctionName=app_fn)["Version"]
    lam.create_alias(FunctionName=app_fn, Name=_LIVE, FunctionVersion=first)
    assert _generation(lam, app_fn) == 1, "before any deployment the alias did not serve version 1"

    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    attempt = 0
    while True:
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=dg, serviceRoleArn=deployer_arn,
                deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            attempt += 1
            # A just-created service role is refused until CodeDeploy can assume it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt >= 10:
                raise
            time.sleep(min(2 ** attempt, 10))

    spec = {"version": 0.0,
            "Resources": [{"target": {"Type": "AWS::Lambda::Function", "Properties": {
                "Name": app_fn, "Alias": _LIVE, "CurrentVersion": first,
                "TargetVersion": second}}}],
            "Hooks": [{"BeforeAllowTraffic": before}, {"AfterAllowTraffic": after}]}
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=dg,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(spec)}})["deploymentId"]
    ctx.on_cleanup(lambda: _stop_if_running(cd, deployment_id))
    assert _DEPLOYMENT_ID.fullmatch(deployment_id), (
        f"the deployment id is not d- and nine upper-case alphanumerics: {len(deployment_id)} chars")

    final = _wait_finished(cd, deployment_id)
    assert final == "Succeeded", f"with both hooks reporting Succeeded the deployment ended {final!r}"

    pre = _hook_report(logs, before, deployment_id)
    post = _hook_report(logs, after, deployment_id)
    assert (pre.get("answer"), post.get("answer")) == ("accepted", "accepted"), (
        f"the hooks' own reports answered {pre.get('answer')!r} and {post.get('answer')!r}")
    for stage, body in (("BeforeAllowTraffic", pre), ("AfterAllowTraffic", post)):
        token = body.get("execution")
        assert isinstance(token, str) and _EXECUTION_ID.fullmatch(token), (
            f"the {stage} hook's execution id is not a base64 token of 64 or more chars: "
            f"{len(str(token))} chars")
    assert pre.get("execution") != post.get("execution"), (
        "both hooks were handed the same lifecycle event hook execution id")
    assert pre.get("generation") == 1, (
        f"before traffic shifted the hook was served generation {pre.get('generation')!r}")
    assert post.get("generation") == 2, (
        f"after traffic shifted the hook was served generation {post.get('generation')!r}")

    for name in ("BeforeAllowTraffic", "AllowTraffic", "AfterAllowTraffic"):
        status = _hook_event_status(cd, deployment_id, name)
        assert status == "Succeeded", f"the {name} event ended {status!r}"
    moved = lam.get_alias(FunctionName=app_fn, Name=_LIVE)
    assert moved["FunctionVersion"] == second and not moved.get("RoutingConfig"), (
        f"the alias did not settle on the new version: {moved['FunctionVersion']!r} "
        f"{moved.get('RoutingConfig')!r}")
    assert _generation(lam, app_fn) == 2, "after the deployment the alias did not serve version 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
