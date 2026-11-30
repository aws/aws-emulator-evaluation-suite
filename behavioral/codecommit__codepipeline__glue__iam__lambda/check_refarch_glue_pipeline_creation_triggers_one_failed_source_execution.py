"""refarch-glue-pipeline-creation-triggers-one-failed-source-execution."""
from __future__ import annotations

import io
import json
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-glue-pipeline-creation-triggers-one-failed-source-execution"
GROUP = 'e2e'
SERVICES = ['codepipeline', 'codecommit', 'glue']

# The creation-triggered execution fails within seconds, but can take tens of seconds to appear;
# the bound is deliberately generous.
_PIPELINE_TERMINAL_DEADLINE_S = 600


@tags('axis:happy-path', 'cap:c4', 'concern:e2e', 'plane:control')
def run(ctx) -> None:
    """Creating a pipeline on a branchless CodeCommit repo runs it once (CreatePipeline trigger);
    it fails at Source with errorDetails.code ConfigurationError, and Deploy, the launcher Lambda
    and the Glue job never run.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/pipelines-about-starting.html
    """
    cc = ctx.client('codecommit')
    cp = ctx.client('codepipeline')
    glue = ctx.client('glue')
    iam = ctx.client('iam')
    lam = ctx.client('lambda')

    repo = ctx.unique_name('sim2real-refarch-glue-repo-')
    cc.create_repository(repositoryName=repo)
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    assert cc.list_branches(repositoryName=repo)['branches'] == [], (
        'the repository has branches, so a Source failure would not be attributable to their absence'
    )

    bucket = _artifact_bucket(ctx)
    job = _glue_job(ctx, glue, iam, bucket)
    launcher = _launcher(ctx, iam, lam, job['role']['arn'])
    pipe = _pipeline(ctx, cp, iam, bucket, repo, launcher, job['name'], job['role']['name'])

    summaries = _poll(
        lambda: _executions(cp, pipe['name']),
        lambda x: bool(x) and x[0]['status'] in ('Failed', 'Succeeded', 'Stopped', 'Superseded'),
        timeout_s=float(_PIPELINE_TERMINAL_DEADLINE_S), interval_s=5.0,
        description=f'pipeline {pipe["name"]} reached a terminal execution state')

    assert len(summaries) == 1, (
        f'the pipeline has {len(summaries)} executions, expected exactly 1. CreatePipeline triggers a '
        f'single run and nothing re-triggers it, because CodePipeline only re-triggers a CodeCommit '
        f'source on a push to the configured branch — and no push can happen to a branch that does '
        f'not exist'
    )
    execution = summaries[0]
    assert execution['status'] == 'Failed', (
        f'the only execution reached {execution["status"]!r}, expected Failed — a Succeeded execution '
        f'against a repository with no branches means the Source action resolved something'
    )
    assert execution['trigger']['triggerType'] == 'CreatePipeline', (
        f'the execution reports triggerType {execution["trigger"]["triggerType"]!r}, expected '
        f'CreatePipeline. This is the fact that explains the single execution in the history: it was '
        f'CloudFormation creating the pipeline, not anybody pushing code'
    )
    assert execution['sourceRevisions'] == [], (
        f'the failed execution reports sourceRevisions {execution["sourceRevisions"]!r}, expected an '
        f'empty list — no revision was ever resolved'
    )

    details = _poll(lambda: _action_executions(cp, pipe['name']),
                    lambda x: any(a['stageName'] == 'Source' for a in x),
                    timeout_s=180.0, interval_s=5.0,
                    description='the Source action execution appeared')
    stages = sorted({a['stageName'] for a in details})
    assert stages == ['Source'], (
        f'the action-execution history covers stages {stages!r}, expected only ["Source"]. A Deploy '
        f'entry means the launcher was invoked, and that is exactly what the operator was told never '
        f'happened'
    )
    source = [a for a in details if a['stageName'] == 'Source'][0]
    assert source['status'] == 'Failed', (
        f'the Source action reports status {source["status"]!r}, expected Failed'
    )
    result = source['output']['executionResult']
    assert result['errorDetails']['code'] == 'ConfigurationError', (
        f'the Source action failed with errorDetails.code {result["errorDetails"]["code"]!r}, expected '
        f'ConfigurationError — a missing branch is a CONFIGURATION problem, not a transient one, and '
        f'the code is what tells the operator not to retry'
    )
    assert result['externalExecutionSummary'], (
        f'the Source action reports externalExecutionSummary '
        f'{result.get("externalExecutionSummary")!r}; the structured code says what class of problem '
        f'it is and this string is the only place the branch name appears'
    )
    assert source['output']['outputArtifacts'] == [], (
        f'the failed Source action produced outputArtifacts {source["output"]["outputArtifacts"]!r}, '
        f'expected none'
    )

    # Source having an execution is the barrier that makes Deploy having none mean "never reached".
    state = cp.get_pipeline_state(name=pipe['name'])
    by_stage = {s['stageName']: s for s in state['stageStates']}
    assert sorted(by_stage) == ['Deploy', 'Source'], (
        f'the pipeline state reports stages {sorted(by_stage)!r}, expected Source and Deploy'
    )
    deploy_actions = by_stage['Deploy']['actionStates']
    assert len(deploy_actions) == 1, (
        f'the Deploy stage reports {len(deploy_actions)} action states, expected 1'
    )
    assert 'latestExecution' not in deploy_actions[0], (
        f'the Deploy action reports latestExecution {deploy_actions[0]["latestExecution"]!r}; a stage '
        f'that has never run must carry no execution at all, and an emulator that seeds an empty one '
        f'makes "never reached" indistinguishable from "reached and did nothing"'
    )
    source_actions = by_stage['Source']['actionStates']
    assert source_actions[0]['latestExecution']['status'] == 'Failed', (
        f'the Source action state reports {source_actions[0].get("latestExecution")!r}; the Source '
        f'stage HAVING an execution is the barrier that makes the Deploy stage having none evidence '
        f'of anything'
    )

    # The far end of the chain: nothing downstream exists.
    runs = _job_runs(glue, job['name'])
    assert runs == [], (
        f'the Glue job has {len(runs)} runs, expected none — "the Glue console shows zero jobs" is the '
        f'observation the whole question starts from, and it is caused by the Source failure above'
    )
    assert _bucket_keys(ctx.client('s3'), bucket) == [], (
        f'the artifact bucket holds {_bucket_keys(ctx.client("s3"), bucket)!r}, expected nothing — '
        f'"the artifact bucket is empty" is the operator\'s second observation'
    )
    groups = ctx.client('logs').describe_log_groups(
        logGroupNamePrefix=f'/aws/lambda/{launcher}')['logGroups']
    assert groups == [], (
        f'the launcher has log groups {[g["logGroupName"] for g in groups]!r}, expected none — a '
        f'Lambda that has never been invoked has no log group, and its absence is how the operator '
        f'confirms the Deploy action never fired'
    )


def _job_runs(glue, name: str) -> list:
    """Every page: the account may hold other entries, so page one is not the answer."""
    out: list = []
    if glue.can_paginate('get_job_runs'):
        for page in glue.get_paginator('get_job_runs').paginate(JobName=name):
            out.extend(page['JobRuns'])
    else:
        out = glue.get_job_runs(JobName=name)['JobRuns']
    return out


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _retry_while(ctx, call, codes, *, total_s, description):
    """Retry call() every 2 s while it fails with one of `codes` (a fresh IAM role is not yet
    usable and no API reports when it is), up to total_s capped by the run's remaining time."""
    left = ctx.time_left()
    timeout_s = total_s if left is None else max(1.0, min(total_s, left - 5.0))
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response['Error']['Code'] not in codes:
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f'{description} never succeeded within {timeout_s:.0f}s: {exc}') from exc
        time.sleep(2)


def _error_code(fn) -> str:
    """The error code fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code']
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


def _role(ctx, iam, service: str, prefix: str, inline: dict | None = None) -> dict:
    name = ctx.unique_name(prefix)
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': service}, 'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName='inline',
                            PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName='inline'))
    return {'name': name, 'arn': arn}


def _artifact_bucket(ctx) -> str:
    """The pipeline artifact store, emptied before deletion (the scenario's autoDeleteObjects)."""
    s3 = ctx.client('s3')
    bucket = ctx.unique_name('sim2real-refarch-glue-artifacts-')
    if ctx.region == 'us-east-1':
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={'LocationConstraint': ctx.region})

    def _drop() -> None:
        try:
            _empty_bucket(s3, bucket)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response['Error']['Code'] not in ('NoSuchBucket',):
                raise RuntimeError(f'bucket {bucket}: {exc}') from exc

    ctx.on_cleanup(_drop)
    return bucket


def _empty_bucket(s3, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains."""
    try:
        for page in s3.get_paginator('list_object_versions').paginate(Bucket=bucket):
            objects = [{'Key': v['Key'], 'VersionId': v['VersionId']}
                       for v in (page.get('Versions') or []) + (page.get('DeleteMarkers') or [])]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={'Objects': objects})
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'NoSuchBucket':
            return 0
        raise
    return len(_bucket_keys(s3, bucket))


def _bucket_keys(s3, bucket: str) -> list:
    """Every page: the account may hold other entries, so page one is not the answer."""
    keys: list = []
    try:
        for page in s3.get_paginator('list_objects_v2').paginate(Bucket=bucket):
            keys.extend(o['Key'] for o in page.get('Contents') or [])
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'NoSuchBucket':
            return []
        raise
    return sorted(keys)


def _launcher(ctx, iam, lam, glue_role_arn: str) -> str:
    """The scenario's asset's launcher, verbatim apart from the CodeCommit fetch.

    The claim under test is that it calls `start_job_run` and then `put_job_success_result` with no
    `get_job_run` between them, so the two calls that carry the claim are copied exactly.
    """
    source = (
        'import json\n'
        'import os\n'
        '\n'
        'import boto3\n'
        '\n'
        'glue = boto3.client("glue")\n'
        'pipeline = boto3.client("codepipeline")\n'
        '\n'
        '\n'
        'def lambda_handler(event, context):\n'
        '    job = event["CodePipeline.job"]\n'
        '    try:\n'
        '        config = job["data"]["actionConfiguration"]["configuration"]\n'
        '        user_params = json.loads(config["UserParameters"])\n'
        '        glue.start_job_run(JobName=user_params["glue_job_name"])\n'
        '        pipeline.put_job_success_result(jobId=job["id"])\n'
        '    except Exception as e:\n'
        '        pipeline.put_job_failure_result(\n'
        '            jobId=job["id"],\n'
        '            failureDetails={\n'
        '                "type": "JobFailed",\n'
        '                "message": str(e),\n'
        '                "externalExecutionId": context.aws_request_id,\n'
        '            },\n'
        '        )\n'
    )
    role = _role(ctx, iam, 'lambda.amazonaws.com', 'sim2real-refarch-glue-launcher-role-', inline={
        'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': ['glue:StartJobRun', 'glue:GetJobRun', 'glue:GetJob'],
             'Resource': '*'},
            {'Effect': 'Allow', 'Action': ['codepipeline:PutJobSuccessResult',
                                           'codepipeline:PutJobFailureResult'], 'Resource': '*'},
            {'Effect': 'Allow', 'Action': 'iam:PassRole', 'Resource': glue_role_arn}]})
    basic = 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
    iam.attach_role_policy(RoleName=role['name'], PolicyArn=basic)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role['name'], PolicyArn=basic))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr('index.py', source)
    name = ctx.unique_name('sim2real-refarch-glue-launcher-')

    # A fresh role is not immediately assumable by Lambda and no API reports when it becomes so, so
    # the bounded retry is what makes this correct. CloudFormation hides the same wait.
    _retry_while(ctx, lambda: lam.create_function(FunctionName=name, Runtime='python3.12',
                                                  Role=role['arn'], Handler='index.lambda_handler',
                                                  Timeout=120, Code={'ZipFile': buf.getvalue()}),
                 ('InvalidParameterValueException',), total_s=120.0,
                 description=f'CreateFunction for {name!r} with a fresh role')
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client('logs'), f'/aws/lambda/{name}'))
    return name


def _reap_log_group(logs, group: str) -> None:
    """Delete a Lambda log group in a bounded loop.

    delete_function leaves /aws/lambda/<fn>, and a late log flush can recreate it after a delete.
    """
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                raise RuntimeError(f'could not delete {group}: {exc}') from exc
        time.sleep(2)
        back = logs.describe_log_groups(logGroupNamePrefix=group)['logGroups']
        if not any(g['logGroupName'] == group for g in back):
            return
    raise RuntimeError(f'log group {group} kept reappearing after 6 delete rounds')


def _glue_job(ctx, glue, iam, bucket: str) -> dict:
    """The under-privileged worker role and the ETL job the launcher starts.

    Job names are unique per account and region, so the name is randomised.
    """
    account = ctx.client('sts').get_caller_identity()['Account']
    name = ctx.unique_name('sim2real-refarch-glue-job-')
    job_arn = f'arn:aws:glue:{ctx.region}:{account}:job/{name}*'
    role = _role(ctx, iam, 'glue.amazonaws.com', 'sim2real-refarch-glue-worker-', inline={
        'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': ['glue:CreateJob', 'glue:StartJobRun'],
             'Resource': [job_arn]},
            {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject'],
             'Resource': [f'arn:aws:s3:::{bucket}', f'arn:aws:s3:::{bucket}/*']}]})
    # IAM propagation exposes no pollable condition; the bounded retry below is the poll.
    _retry_while(ctx, lambda: glue.create_job(Name=name, Role=role['arn'],
                                              Command={'Name': 'glueetl',
                                                       'ScriptLocation': f's3://{bucket}/etl.py'},
                                              GlueVersion='4.0', NumberOfWorkers=2,
                                              WorkerType='G.1X'),
                 ('InvalidInputException', 'AccessDeniedException'), total_s=120.0,
                 description=f'CreateJob for {name!r} with a fresh role')
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))
    return {'name': name, 'role': role}


def _pipeline(ctx, cp, iam, bucket: str, repo: str, launcher: str, glue_job: str,
              glue_role: str) -> dict:
    """The Source -> Deploy pipeline: a CodeCommit source on `main` and a Lambda invoke deploy.

    The failure under test is CodePipeline's branch resolution against CodeCommit, so no S3 source.
    """
    role = _role(ctx, iam, 'codepipeline.amazonaws.com', 'sim2real-refarch-glue-pipeline-role-',
                 inline={'Version': '2012-10-17', 'Statement': [
                     {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:GetObjectVersion',
                                                    's3:PutObject', 's3:GetBucketVersioning',
                                                    's3:ListBucket'],
                      'Resource': [f'arn:aws:s3:::{bucket}', f'arn:aws:s3:::{bucket}/*']},
                     {'Effect': 'Allow', 'Action': ['codecommit:GetBranch', 'codecommit:GetCommit',
                                                    'codecommit:UploadArchive',
                                                    'codecommit:GetUploadArchiveStatus',
                                                    'codecommit:CancelUploadArchive'],
                      'Resource': '*'},
                     {'Effect': 'Allow', 'Action': ['lambda:InvokeFunction', 'lambda:ListFunctions'],
                      'Resource': '*'}]})
    user_params = json.dumps({'glue_job_name': glue_job, 'glue_role': glue_role})
    name = ctx.unique_name('sim2real-refarch-glue-pipeline-')
    declaration = {
        'name': name, 'roleArn': role['arn'], 'pipelineType': 'V2',
        'artifactStore': {'type': 'S3', 'location': bucket},
        'stages': [
            {'name': 'Source', 'actions': [{
                'name': 'Source',
                'actionTypeId': {'category': 'Source', 'owner': 'AWS',
                                 'provider': 'CodeCommit', 'version': '1'},
                'configuration': {'RepositoryName': repo, 'BranchName': 'main',
                                  'PollForSourceChanges': 'false'},
                'outputArtifacts': [{'name': 'src'}], 'runOrder': 1}]},
            {'name': 'Deploy', 'actions': [{
                'name': 'Deploy',
                'actionTypeId': {'category': 'Invoke', 'owner': 'AWS',
                                 'provider': 'Lambda', 'version': '1'},
                'configuration': {'FunctionName': launcher, 'UserParameters': user_params},
                'inputArtifacts': [{'name': 'src'}], 'runOrder': 1}]}]}

    # A fresh pipeline role is not immediately assumable and CreatePipeline validates it.
    created = _retry_while(ctx, lambda: cp.create_pipeline(pipeline=declaration),
                           ('InvalidStructureException', 'ValidationException'), total_s=160.0,
                           description=f'CreatePipeline for {name!r} with a fresh role')
    ctx.on_cleanup(lambda: cp.delete_pipeline(name=name))
    return {'name': name, 'role': role, 'created': created, 'user_params': user_params}


def _executions(cp, name: str) -> list:
    """Every execution summary, newest first."""
    out: list = []
    if cp.can_paginate('list_pipeline_executions'):
        for page in cp.get_paginator('list_pipeline_executions').paginate(pipelineName=name):
            out.extend(page['pipelineExecutionSummaries'])
    else:
        out = cp.list_pipeline_executions(pipelineName=name)['pipelineExecutionSummaries']
    return out


def _action_executions(cp, name: str) -> list:
    out: list = []
    if cp.can_paginate('list_action_executions'):
        for page in cp.get_paginator('list_action_executions').paginate(pipelineName=name):
            out.extend(page['actionExecutionDetails'])
    else:
        out = cp.list_action_executions(pipelineName=name)['actionExecutionDetails']
    return out

if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
