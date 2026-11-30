"""refarch-batch-lambda-wrapper-config-update-replaces-env-leaves-code-untouched."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import ssl
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-lambda-wrapper-config-update-replaces-env-leaves-code-untouched"
GROUP = 'packaging'
SERVICES = ['lambda']


@tags('axis:happy-path', 'concern:data-plane', 'dp:endpoint', 'plane:data')
def run(ctx) -> None:
    """UpdateFunctionConfiguration replaces Environment.Variables wholesale, and a config-only
    update leaves the deployed code byte-identical: repointing JOB_QUEUE/JOB_DEFINITION must not
    drop an unrelated variable by merging, nor invalidate the handler bytes a diagnosis relied on.
    """
    iam = ctx.client('iam')
    lam = ctx.client('lambda')

    handler_src = (
        'import boto3\n'
        'import json\n'
        'import os\n'
        '\n'
        '\n'
        'def handler(event, context):\n'
        '    batch = boto3.client("batch")\n'
        '    job_queue = os.environ["JOB_QUEUE"]\n'
        '    job_definition = os.environ["JOB_DEFINITION"]\n'
        '    response = batch.submit_job(\n'
        '        jobName="sim2real-refarch-batch-wrapper-job",\n'
        '        jobQueue=job_queue,\n'
        '        jobDefinition=job_definition,\n'
        '        parameters={\n'
        '            "size": "600000000",\n'
        '            "threads": "2",\n'
        '            "benchmark-type": "simple",\n'
        '            "matrix-size": "1200",\n'
        '        },\n'
        '    )\n'
        '    return {"statusCode": 200, "body": json.dumps({"jobId": response["jobId"]})}\n'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr('index.py', handler_src)
    payload = buf.getvalue()
    want_sha = base64.b64encode(hashlib.sha256(payload).digest()).decode()

    # These stand in for real queue and job definition ARNs; the claim under
    # test is config-vs-code independence, so a syntactically valid ARN is enough and costs nothing.
    queue_1 = f'arn:aws:batch:{ctx.region}:{ctx.account}:job-queue/sim2real-refarch-batch-queue'
    definition_1 = (f'arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/'
                     f'sim2real-refarch-batch-def:1')
    # The operator's remediation attempt: repoint at a different queue/definition without touching
    # the handler. LOG_LEVEL must disappear on this update if Environment.Variables truly replaces
    # rather than merges.
    queue_2 = f'arn:aws:batch:{ctx.region}:{ctx.account}:job-queue/sim2real-refarch-batch-queue-2'
    definition_2 = (f'arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/'
                     f'sim2real-refarch-batch-def-2:1')

    role_name = ctx.unique_name('sim2real-refarch-batch-fnrole-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'lambda.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    role = iam.create_role(RoleName=role_name,
                           AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    basic = 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
    iam.attach_role_policy(RoleName=role_name, PolicyArn=basic)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=basic))

    name = ctx.unique_name('sim2real-refarch-batch-fn-')
    # A fresh role is not immediately assumable by Lambda and no API reports when it becomes so.
    for _ in range(14):
        try:
            lam.create_function(
                FunctionName=name, Runtime='python3.12', Role=role['Arn'],
                Handler='index.handler', Timeout=60, Code={'ZipFile': payload},
                Environment={'Variables': {
                    'JOB_QUEUE': queue_1, 'JOB_DEFINITION': definition_1, 'LOG_LEVEL': 'DEBUG'}},
                Tags={'sim2real': CHECK})
            break
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'InvalidParameterValueException':
                raise
            time.sleep(4)
    else:
        raise AssertionError(f'{name!r} never became creatable: the role stayed unassumable')
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client('logs'), f'/aws/lambda/{name}'))
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))

    _wait_ready(lam, name)
    cfg_1 = lam.get_function_configuration(FunctionName=name)
    assert cfg_1['Environment']['Variables'] == {
        'JOB_QUEUE': queue_1, 'JOB_DEFINITION': definition_1, 'LOG_LEVEL': 'DEBUG'}, (
        f'the function stored environment {cfg_1["Environment"]["Variables"]!r} right after '
        f'creation, expected exactly JOB_QUEUE, JOB_DEFINITION and LOG_LEVEL'
    )
    assert cfg_1['CodeSha256'] == want_sha, (
        f'the function reports CodeSha256 {cfg_1["CodeSha256"]!r}, expected {want_sha!r} for the '
        f'bundle that was uploaded'
    )
    source_1 = _fetch_source(ctx, lam, name, want_sha)
    assert source_1 == handler_src, (
        f'the fetched index.py differs from the uploaded handler ({len(source_1)} vs '
        f'{len(handler_src)} chars) before any configuration change'
    )

    # ---- the operator's fix: repoint JOB_QUEUE/JOB_DEFINITION, drop no other variable on purpose ----
    lam.update_function_configuration(
        FunctionName=name,
        Environment={'Variables': {'JOB_QUEUE': queue_2, 'JOB_DEFINITION': definition_2}})
    _wait_ready(lam, name)

    cfg_2 = lam.get_function_configuration(FunctionName=name)
    assert cfg_2['Environment']['Variables'] == {'JOB_QUEUE': queue_2, 'JOB_DEFINITION': definition_2}, (
        f'after UpdateFunctionConfiguration with Environment.Variables='
        f'{{"JOB_QUEUE": ..., "JOB_DEFINITION": ...}}, the function reports '
        f'{cfg_2["Environment"]["Variables"]!r} — the old values and LOG_LEVEL must be fully '
        f'replaced, not merged'
    )
    assert cfg_2['CodeSha256'] == want_sha, (
        f'an environment-only UpdateFunctionConfiguration changed CodeSha256 from {want_sha!r} to '
        f'{cfg_2["CodeSha256"]!r} — a config update must never touch the deployed code'
    )
    source_2 = _fetch_source(ctx, lam, name, want_sha)
    assert source_2 == handler_src, (
        f'after the configuration-only update, Code.Location serves {len(source_2)} chars, expected '
        f'the original {len(handler_src)}-char handler — the prior source-read diagnosis would now '
        f'be reading the wrong bytes'
    )


def _fetch_source(ctx, lam, name: str, want_sha: str) -> str:
    """GetFunction's Code.Location, downloaded and unzipped; raises on a hash or shape mismatch."""
    got = lam.get_function(FunctionName=name)
    location = got['Code']['Location']
    target, route = ctx.endpoint_route(location)
    req = urllib.request.Request(target, method='GET', headers=route)
    with urllib.request.urlopen(req, timeout=60, context=_ssl_context(ctx.http_verify)) as response:
        assert response.status == 200, (
            f'fetching Code.Location returned HTTP {response.status}; a presigned URL that does not '
            f'resolve makes the whole source-reading derivation impossible'
        )
        fetched = response.read()

    fetched_sha = base64.b64encode(hashlib.sha256(fetched).digest()).decode()
    assert fetched_sha == want_sha, (
        f'the bundle fetched from Code.Location hashes to {fetched_sha!r}, but the function reports '
        f'{want_sha!r} — the URL served bytes that are not this function\'s code'
    )
    with zipfile.ZipFile(io.BytesIO(fetched)) as archive:
        names = sorted(archive.namelist())
        assert names == ['index.py'], (
            f'the fetched bundle contains {names!r}, expected exactly index.py'
        )
        return archive.read('index.py').decode()


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _wait_ready(lam, name: str, timeout_s: float = 120.0) -> dict:
    """Poll until State=Active and LastUpdateStatus=Successful. Raises on Failed or on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get('State') == 'Failed' or cfg.get('LastUpdateStatus') == 'Failed':
            raise AssertionError(
                f'{name} failed to become ready: State={cfg.get("State")!r} '
                f'LastUpdateStatus={cfg.get("LastUpdateStatus")!r}'
            )
        if cfg.get('State') == 'Active' and cfg.get('LastUpdateStatus') in (None, 'Successful'):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(
                f'{name} not ready within {timeout_s}s: State={cfg.get("State")!r} '
                f'LastUpdateStatus={cfg.get("LastUpdateStatus")!r}'
            )
        time.sleep(2)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    delete_function does not remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group, so one delete is one round,
    not a teardown. Raises if it is still coming back when ``budget_s`` runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)['logGroups']
        if any(g['logGroupName'] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f'{name} still present after {budget_s}s of deletes; {absent} clean reads'
                )
            time.sleep(interval_s)


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
