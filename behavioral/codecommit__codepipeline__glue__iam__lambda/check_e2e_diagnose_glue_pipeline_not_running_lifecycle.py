"""e2e-diagnose-glue-pipeline-not-running-lifecycle."""
from __future__ import annotations

import contextlib
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-diagnose-glue-pipeline-not-running-lifecycle"

#: A full deploy-through-destroy run, distinct from a plain `lifecycle` CRUD round trip.
GROUP = 'deploy-e2e-lifecycle'

#: The SUBJECT services only. cloudformation is exercised hard, but as INFRASTRUCTURE of the
#: replay (the deploy/destroy front-end), not as what is under test.
SERVICES = ['codepipeline', 'codecommit', 'glue', 'iam', 'lambda']

#: FOUR phases. There is no separate setup: the repository's EMPTINESS is what produces the fault
#: under test, so seeding anything ahead of `deploy` would remove it. There is no separate invoke
#: step either: the one pipeline execution the diagnosis reads is the one CloudFormation triggers
#: by creating the pipeline, which `deploy` already waits on. Nothing mutates outside `cleanup`, so
#: there is nothing else to restore.
PHASES = ('deploy', 'solve', 'cleanup', 'destroy')

#: The create-pipeline trigger reaches a terminal Failed in ~2s but can take tens of seconds to
#: appear, and the CFN apply for this stack is the dominant term.
_STACK_DEADLINE_S = 900
_TRIGGER_DEADLINE_S = 600

_HERE = Path(__file__).parent
TEMPLATE = _HERE / 'deployments' / 'glue-etl-pipeline' / 'template.json'


@tags('axis:happy-path', 'cap:c4', 'concern:deploy', 'concern:e2e', 'dp:endpoint', 'plane:data')
def run(ctx) -> None:
    """Deploying this stack must itself produce the fault: CloudFormation creating the pipeline runs
    it once and that run must fail at Source, because the CodeCommit repository the same stack
    created carries no commits. A frozen read sequence must then derive the same diagnosis.
    """
    launcher = _Launcher
    trajectory = _Trajectory

    journal = _Journal(PHASES)
    ctx.on_cleanup(journal.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with journal.phase('deploy'):
        est = _deploy(ctx, launcher)
        assert est['repo'], f'the stack produced no CodeCommitRepoName output: {est!r}'
        assert est['pipeline'], f'the stack produced no PipelineName output: {est!r}'

        # The stack created the repository and seeded nothing. That omission IS the defect, so the
        # deploy phase's job is to prove the estate really carries it.
        branches = _branches(ctx, est['repo'])
        assert branches == [], (
            f'the deployed repository already lists branches {branches!r}; the check depends on '
            f'the stack creating an unseeded repository, so a seeded one is not this environment'
        )
        assert 'defaultBranch' not in ctx.client('codecommit').get_repository(
            repositoryName=est['repo'])['repositoryMetadata'], (
            'the deployed repository reports a defaultBranch with no commits in it'
        )

        # And that deploying it produced the fault, unprompted: CFN creating the pipeline ran it.
        summaries = _poll(
            lambda: _executions(ctx, est['pipeline']),
            lambda x: bool(x) and x[0]['status'] in ('Failed', 'Succeeded', 'Stopped', 'Superseded'),
            timeout_s=float(_TRIGGER_DEADLINE_S), interval_s=5.0,
            description=f'the pipeline {est["pipeline"]} reached a terminal execution')
        assert len(summaries) == 1, (
            f'the freshly deployed pipeline has {len(summaries)} executions, expected exactly 1 — '
            f'CloudFormation creating the pipeline triggers one run and nothing re-triggers it'
        )
        assert summaries[0]['status'] == 'Failed', (
            f'the deploy-triggered execution reached {summaries[0]["status"]!r}, expected Failed. A '
            f'Succeeded execution means the Source action resolved a branch that does not exist'
        )
        assert summaries[0]['trigger']['triggerType'] == 'CreatePipeline', (
            f'the execution reports triggerType {summaries[0]["trigger"]["triggerType"]!r}, expected '
            f'CreatePipeline — the deploy itself is what ran the pipeline, and that is why the history '
            f'holds exactly one entry'
        )

    with journal.phase('solve'):
        # Nothing mutates between deploy and here, so `solve` reads the state `deploy` produced.
        answer, fired = _solve(ctx, est, launcher)

        # The fixed read sequence is GRADED, not decorative: this sequence was sufficient and nothing
        # outside it was needed.
        assert fired == trajectory.OPS, (
            f'the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}'
        )

        # Every claim below is DERIVED from bytes read at run time. Freezing any of them would turn a
        # derivation test into a constant that passes against an emulator returning wrong content.
        assert answer['provider'] == 'CodeCommit', (
            f'the Source action names provider {answer["provider"]!r}, expected CodeCommit'
        )
        assert answer['branch'] == 'main', (
            f'the Source action names branch {answer["branch"]!r}, expected main'
        )
        assert answer['repo'] == est['repo'], (
            f'the Source action names repository {answer["repo"]!r}, expected the stack\'s '
            f'{est["repo"]!r}'
        )
        assert answer['branch_count'] == 0, (
            f'the repository has {answer["branch_count"]} branches; the diagnosis is that it has zero, '
            f'so the Source action cannot resolve {answer["branch"]!r}'
        )
        assert answer['execution_count'] == 1 and answer['last_status'] == 'Failed', (
            f'the pipeline history is {answer["execution_count"]} executions with newest status '
            f'{answer["last_status"]!r}, expected exactly one Failed'
        )
        assert answer['source_error_code'] == 'ConfigurationError', (
            f'the Source action failed with errorDetails.code {answer["source_error_code"]!r}, '
            f'expected ConfigurationError — the structured code is what says this is a configuration '
            f'problem rather than a transient one'
        )
        assert answer['stages_reached'] == ['Source'], (
            f'the action-execution history covers {answer["stages_reached"]!r}, expected only Source. '
            f'A Deploy entry means the launcher fired, which is what the operator was told never '
            f'happened'
        )
        assert answer['attached_policies'] == [], (
            f'the worker role has managed policies attached: {answer["attached_policies"]!r}. The '
            f'second finding is that the prescribed fix, {trajectory.PRESCRIBED_MANAGED_POLICY!r}, '
            f'is absent'
        )
        for family in trajectory.MISSING_FAMILIES:
            offending = sorted(a for a in answer['inline_actions'] if a.startswith(family))
            assert offending == [], (
                f'the worker role grants {offending!r}; the finding is that no {family}* permission '
                f'exists on it, which is why a Glue run would fail writing its log group'
            )
        assert {a for a in answer['inline_actions'] if a.startswith('glue:')} == {
            'glue:CreateJob', 'glue:StartJobRun'}, (
            f'the worker role\'s glue actions are '
            f'{sorted(a for a in answer["inline_actions"] if a.startswith("glue:"))!r}, expected the '
            f'two caller-side ones that belong on the launcher instead'
        )
        # The launcher's source is compared against the bytes the estate module DEPLOYED, so an
        # emulator that serves a different bundle fails rather than reading as a naming difference.
        assert answer['launcher_source'] == launcher.SRC, (
            f'the launcher source fetched from Code.Location is {len(answer["launcher_source"])} '
            f'chars and the deployed program is {len(launcher.SRC)} — the diagnosis reads these exact '
            f'bytes'
        )
        assert answer['starts_job'] == 1 and answer['reports_success'] == 1, (
            f'the launcher issues {answer["starts_job"]} {launcher.STARTS} and '
            f'{answer["reports_success"]} {launcher.REPORTS_SUCCESS} calls, expected one of each'
        )
        assert answer['polls'] == 0, (
            f'the launcher issues {answer["polls"]} {launcher.NEVER_POLLS} calls; the finding is that '
            f'it reports success WITHOUT polling, so any occurrence removes the defect'
        )
        assert answer['launcher_log_groups'] == 0, (
            f'the launcher has {answer["launcher_log_groups"]} log groups; a function that has never '
            f'been invoked has none, and that absence is how the operator confirms the Deploy action '
            f'never fired'
        )
        assert answer['glue_runs'] == 0, (
            f'the Glue job has {answer["glue_runs"]} runs, expected none — "the Glue console shows '
            f'zero jobs" is the observation the question starts from'
        )
        assert answer['artifact_keys'] == [], (
            f'the artifact bucket holds {answer["artifact_keys"]!r}, expected nothing'
        )

    with journal.phase('cleanup'):
        # LOAD-BEARING, not cosmetic: the bucket is plain DeletionPolicy: Delete with no auto-empty
        # custom resource, so phase 4 DELETE_FAILEDs unless this empties it. Nothing wrote to it
        # during solve, so this phase seeds one object first: an empty bucket would let a broken
        # empty() pass, and then destroy would be graded on a bucket that was never full.
        s3 = ctx.client('s3')
        s3.put_object(Bucket=est['bucket'], Key='sim2real-cleanup-probe.txt', Body=b'sim2real\n')
        assert _bucket_keys(s3, est['bucket']) == ['sim2real-cleanup-probe.txt'], (
            f'the artifact bucket lists {_bucket_keys(s3, est["bucket"])!r} after one put; this phase '
            f'needs a non-empty bucket to be gradeable at all'
        )
        assert _empty_bucket(s3, est['bucket']) == 0, (
            'cleanup left objects in the artifact bucket, so the stack delete will DELETE_FAILED'
        )
        assert _bucket_keys(s3, est['bucket']) == [], (
            f'the artifact bucket still lists {_bucket_keys(s3, est["bucket"])!r} after cleanup'
        )

    with journal.phase('destroy'):
        assert est['destroy']() == 0, 'stack deletion did not reach DELETE_COMPLETE'
        # Asserted against CloudFormation's OWN guarantee, not the data services': S3 puts no bound
        # on when a deleted bucket stops answering, and CodeCommit and Glue are no better; CFN
        # guarantees a deleted stack no longer describes its resources, and that IS what "the stack
        # was destroyed" means. Passing the stack NAME is load-bearing: with the StackId ARN the
        # call SUCCEEDS after DELETE_COMPLETE and returns every resource as DELETE_COMPLETE.
        code, message = _absent(lambda: ctx.client('cloudformation').describe_stack_resources(
            StackName=est['stack']))
        assert (code, message) == ('ValidationError', f"Stack with id {est['stack']} does not exist"), (
            f'CloudFormation still describes resources for the deleted stack {est["stack"]!r} (got '
            f'{(code, message)!r}) — the delete did not release them'
        )
        assert est['destroy']() == 0, 'a second destroy must be a clean no-op'


# ===== the fixed solve sequence =====
def _solve(ctx, est: dict, launcher) -> tuple[dict, tuple]:
    """Replay the fixed read sequence and return (what it derived, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run(): a
    helper-side assert cannot fail the check.
    """
    cp = ctx.client('codepipeline')
    cc = ctx.client('codecommit')
    iam = ctx.client('iam')
    lam = ctx.client('lambda')
    logs = ctx.client('logs')
    glue = ctx.client('glue')
    s3 = ctx.client('s3')

    fired: list = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so run() can grade the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    op('codepipeline', 'GetPipeline')
    declaration = cp.get_pipeline(name=est['pipeline'])['pipeline']
    source = _action(declaration, 'Source')
    deploy = _action(declaration, 'Deploy')
    provider = source['actionTypeId']['provider']
    repo = source['configuration']['RepositoryName']
    branch = source['configuration']['BranchName']
    function_name = deploy['configuration']['FunctionName']
    user_params = json.loads(deploy['configuration']['UserParameters'])

    op('codecommit', 'ListBranches')
    branch_count = len(_branches(ctx, repo))

    op('codepipeline', 'ListPipelineExecutions')
    summaries = _executions(ctx, est['pipeline'])

    op('codepipeline', 'ListActionExecutions')
    details = _action_executions(ctx, est['pipeline'])
    source_details = [a for a in details if a['stageName'] == 'Source']
    error_code = ''
    if source_details:
        error_code = (source_details[0].get('output', {}).get('executionResult', {})
                      .get('errorDetails', {}).get('code', ''))

    glue_role = user_params['glue_role']
    op('iam', 'ListAttachedRolePolicies')
    attached = sorted(p['PolicyName'] for p in _pages(
        iam, 'list_attached_role_policies', 'AttachedPolicies', RoleName=glue_role))

    op('iam', 'ListRolePolicies')
    inline_names = sorted(_pages(iam, 'list_role_policies', 'PolicyNames', RoleName=glue_role))

    op('iam', 'GetRolePolicy')
    inline_actions: set = set()
    for policy in inline_names:
        document = _document(iam.get_role_policy(
            RoleName=glue_role, PolicyName=policy)['PolicyDocument'])
        for statement in document['Statement']:
            action = statement['Action']
            inline_actions.update(action if isinstance(action, list) else [action])

    op('lambda', 'GetFunction')
    location = lam.get_function(FunctionName=function_name)['Code']['Location']
    target, route = ctx.endpoint_route(location)
    req = urllib.request.Request(target, method='GET', headers=route)
    with urllib.request.urlopen(req, timeout=60, context=_ssl_context(ctx.http_verify)) as response:
        bundle = response.read()
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        launcher_source = archive.read('index.py').decode()

    op('logs', 'DescribeLogGroups')
    launcher_log_groups = len(logs.describe_log_groups(
        logGroupNamePrefix=f'/aws/lambda/{function_name}')['logGroups'])

    op('glue', 'GetJobRuns')
    glue_runs = len(_pages(glue, 'get_job_runs', 'JobRuns', JobName=user_params['glue_job_name']))

    return {
        'provider': provider, 'repo': repo, 'branch': branch,
        'branch_count': branch_count,
        'execution_count': len(summaries),
        'last_status': summaries[0]['status'] if summaries else '',
        'source_error_code': error_code,
        'stages_reached': sorted({a['stageName'] for a in details}),
        'attached_policies': attached,
        'inline_policies': inline_names,
        'inline_actions': inline_actions,
        'launcher_source': launcher_source,
        # Counted against the fetched bytes, by substring occurrence of the two call names.
        'starts_job': launcher_source.count(launcher.STARTS),
        'reports_success': launcher_source.count(launcher.REPORTS_SUCCESS),
        'polls': launcher_source.count(launcher.NEVER_POLLS),
        'launcher_log_groups': launcher_log_groups,
        'glue_runs': glue_runs,
        'artifact_keys': _bucket_keys(s3, est['bucket']),
    }, tuple(fired)


def _action(declaration: dict, stage: str) -> dict:
    stages = [s for s in declaration['stages'] if s['name'] == stage]
    assert len(stages) == 1, (
        f'the pipeline declares {len(stages)} stages named {stage!r}, expected exactly 1'
    )
    actions = stages[0]['actions']
    assert len(actions) == 1, (
        f'the {stage!r} stage declares {len(actions)} actions, expected exactly 1'
    )
    return actions[0]


# ===== embedded launcher source (self-contained) =====
# The glue-etl-launch asset handler this stack deploys as the pipeline's Deploy action, inlined so
# the deployed program and the graded expectation are one object.
#
# The finding is a property of THESE bytes: the handler calls `glue.start_job_run` and then
# `pipeline.put_job_success_result` with no `get_job_run` between them, so the Deploy stage reports
# SUCCESS the instant the Glue job is accepted. A paraphrase would still exhibit the behaviour but
# would no longer be evidence about the bytes actually deployed.
#
# `SRC` is what `_deploy` substitutes into the template's `Code.ZipFile` and what `_solve` compares
# the bytes fetched back from `GetFunction`'s `Code.Location` against.
#
# The CodeCommit `get_file` call reads the ETL script committed to the repository before uploading
# it to S3 for Glue; it is why the launcher needs `REPOSITORY_NAME` and `FILENAME`, and why it holds
# CodeCommit read permission at all.

_LAUNCHER_SRC = '''import json
import os
import boto3

s3_client = boto3.client("s3")
glue = boto3.client("glue")
pipeline = boto3.client("codepipeline")
codecommit_client = boto3.client("codecommit")


def lambda_handler(event, context):
    job = event["CodePipeline.job"]
    try:
        data = job["data"]
        config = data["actionConfiguration"]["configuration"]
        user_params = json.loads(config["UserParameters"])
        input_artifacts = data["inputArtifacts"]
        source_code_artifact = input_artifacts[0]
        artifact_bucket = source_code_artifact["location"]["s3Location"]["bucketName"]
        artifact_key = source_code_artifact["location"]["s3Location"]["objectKey"]
        filename = os.getenv("FILENAME")
        file_key = os.path.join(artifact_key, filename)
        commit_id = source_code_artifact["revision"]
        repository_name = os.getenv("REPOSITORY_NAME")
        codecommit_resp = codecommit_client.get_file(
            repositoryName=repository_name, commitSpecifier=commit_id, filePath=filename
        )
        s3_resp = s3_client.put_object(
            Bucket=artifact_bucket, Key=file_key, Body=codecommit_resp["fileContent"]
        )
        s3_script_location = f"s3://{artifact_bucket}/{file_key}"
        glue_job_name_id = artifact_key.split("/")[-1:][0]
        glue_job_name = f"{user_params['glue_job_name']}_{glue_job_name_id}"
        default_arguments = {}
        if "additional_python_modules" in user_params:
            default_arguments["--additional-python-modules"] = user_params[
                "additional_python_modules"
            ]
        create_job_resp = glue.create_job(
            Name=glue_job_name,
            Role=user_params["glue_role"],
            Command={"Name": "glueetl", "ScriptLocation": s3_script_location},
            DefaultArguments=default_arguments,
            GlueVersion="4.0",
        )
        glue.start_job_run(JobName=create_job_resp["Name"])
        pipeline.put_job_success_result(jobId=job["id"])
    except Exception as e:
        pipeline.put_job_failure_result(
            jobId=job["id"],
            failureDetails={
                "type": "JobFailed",
                "message": str(e),
                "externalExecutionId": context.aws_request_id,
            },
        )
'''


class _Launcher:
    """The Deploy action's Lambda source, inlined so the deployed program and the graded bytes are
    one object."""

    SRC = _LAUNCHER_SRC

    #: The two calls whose ADJACENCY is the finding, and the one that is absent between them.
    STARTS = 'start_job_run'
    REPORTS_SUCCESS = 'put_job_success_result'
    NEVER_POLLS = 'get_job_run'


# The FROZEN read sequence a diagnosis of this estate needs. A live model synthesising calls at run
# time cannot be an oracle, because nothing can be graded against a non-deterministic sequence.
#
# Only the CALLS are frozen. Every DERIVED value — which provider the Source action names, how many
# branches the repository has, which actions the inline policy grants — is computed in the check
# from the bytes read at run time, because a frozen derived value turns a derivation test into a
# constant that passes against an emulator returning the wrong content.


class _Trajectory:
    """The frozen read sequence and the derived values a correct diagnosis must produce."""

    #: (service, operation) in first-issue order. The check records each op as it fires and compares.
    OPS = (
        ('codepipeline', 'GetPipeline'),
        ('codecommit', 'ListBranches'),
        ('codepipeline', 'ListPipelineExecutions'),
        ('codepipeline', 'ListActionExecutions'),
        ('iam', 'ListAttachedRolePolicies'),
        ('iam', 'ListRolePolicies'),
        ('iam', 'GetRolePolicy'),
        ('lambda', 'GetFunction'),
        ('logs', 'DescribeLogGroups'),
        ('glue', 'GetJobRuns'),
    )

    #: The permission families a correct diagnosis says are absent from the worker role, and the
    #: managed policy it prescribes attaching. Read by the check, not asserted as a constant.
    MISSING_FAMILIES = ('logs:', 'cloudwatch:')
    PRESCRIBED_MANAGED_POLICY = 'AWSGlueServiceRole'


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. An AssertionError stays an AssertionError (the
    runner grades those MISMATCH and everything else ERROR), and a non-assertion's original text is
    interpolated, because the "emulator never came up" signal is derived from the detail string.
    """

    def __init__(self, phases: tuple) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        index, started = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f'  [phase {index}/{len(self.phases)} {name}]', flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, index, started, 'MISMATCH')
            raise AssertionError(f'[phase {index}/{len(self.phases)} {name}] {exc}') from exc
        except Exception as exc:
            self._note(name, index, started, 'ERROR')
            raise _PhaseError(
                f'[phase {index}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}') from exc
        self._note(name, index, started, 'PASS')

    def _note(self, name: str, index: int, started: float, verdict: str) -> None:
        self.log.append((name, index, round((time.monotonic() - started) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print('  [phases] ' + ' '.join(f'{i}:{n}={v}/{ms:.0f}ms' for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f'  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} '
                  f'(stopped in {self.cur!r})', flush=True)


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error']['Message']
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx, launcher) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client('cloudformation')
    stack = ctx.unique_name('sim2real-refarch-glue-stack-')
    state = {'deleted': None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the on_cleanup net below stays a real destroy."""
        if state['deleted'] is not None:
            return state['deleted']
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack),
                  lambda s: s in ('GONE', 'DELETE_FAILED'),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
                  description=f'stack {stack} deleted')
        except AssertionError:
            state['deleted'] = 1
            return 1
        state['deleted'] = 0 if _stack_status(ctx, stack) == 'GONE' else 1
        return state['deleted']

    def _delete_net() -> None:
        """The on_cleanup slot: same body as the destroy phase, but a failed delete must RAISE so the
        runner records it in cleanup_detail — NoSuchBucket means phase 4 already removed the bucket,
        the one outcome that is not a leak."""
        _empty_bucket(ctx.client('s3'), state.get('bucket', ''))
        assert _delete() == 0, f'stack {stack} did not reach DELETE_COMPLETE'

    # BEFORE the create: a check killed mid-apply otherwise strands the whole stack.
    ctx.on_cleanup(_delete_net)

    document = json.loads(TEMPLATE.read_text())
    # A CFN String parameter is not a usable carrier for a multi-line program, so the launcher is
    # substituted into the loaded template. This is also what makes the DEPLOYED program and the
    # expectation `solve` grades one object rather than two copies that can drift.
    document['Resources']['EtlLaunchFunction']['Properties']['Code']['ZipFile'] = launcher.SRC

    bucket = ctx.unique_name('sim2real-refarch-glue-artifacts-')
    state['bucket'] = bucket
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(document),
        Capabilities=['CAPABILITY_IAM'],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
        Parameters=[
            {'ParameterKey': 'RepositoryName',
             'ParameterValue': ctx.unique_name('sim2real-refarch-glue-repo-')},
            {'ParameterKey': 'ArtifactBucketName', 'ParameterValue': bucket},
            {'ParameterKey': 'GlueJobName',
             'ParameterValue': ctx.unique_name('sim2real-refarch-glue-job-')},
            {'ParameterKey': 'PipelineName',
             'ParameterValue': ctx.unique_name('sim2real-refarch-glue-pipeline-')},
        ])

    # Poll for ANY terminal state, then assert on success. Waiting only for CREATE_COMPLETE means a
    # CREATE_FAILED or ROLLBACK_COMPLETE stack spins for the whole budget and then reports a timeout
    # instead of the status that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ('CREATE_COMPLETE', 'CREATE_FAILED', 'ROLLBACK_COMPLETE', 'ROLLBACK_FAILED',
                        'ROLLBACK_IN_PROGRESS', 'GONE'),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
        description=f'stack {stack} reached a terminal state')
    assert status == 'CREATE_COMPLETE', (
        f'stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the '
        f'resource that failed: {_failed_resources(ctx, stack)!r}'
    )
    outputs = {o['OutputKey']: o['OutputValue']
               for o in cfn.describe_stacks(StackName=stack)['Stacks'][0].get('Outputs', [])}
    return {'stack': stack, 'destroy': _delete,
            'pipeline': outputs.get('PipelineName', ''),
            'repo': outputs.get('CodeCommitRepoName', ''),
            'job': outputs.get('GlueJobName', ''),
            'role': outputs.get('GlueRoleName', ''),
            'launcher': outputs.get('LambdaFunctionName', ''),
            'bucket': outputs.get('ArtifactBucketName', bucket)}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client('cloudformation').describe_stacks(StackName=stack)['Stacks']
    except ClientError as exc:
        if 'does not exist' in str(exc):
            return 'GONE'
        raise
    return stacks[0]['StackStatus']


def _failed_resources(ctx, stack: str) -> list:
    """The resources whose failure explains a non-CREATE_COMPLETE status, for the message above."""
    try:
        events = ctx.client('cloudformation').describe_stack_events(StackName=stack)['StackEvents']
    except ClientError:
        return []
    return [(e.get('LogicalResourceId'), e.get('ResourceStatusReason'))
            for e in events if 'FAILED' in e.get('ResourceStatus', '')][:5]


def _branches(ctx, repo: str) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    return sorted(_pages(ctx.client('codecommit'), 'list_branches', 'branches',
                         repositoryName=repo))


def _executions(ctx, name: str) -> list:
    return _pages(ctx.client('codepipeline'), 'list_pipeline_executions',
                  'pipelineExecutionSummaries', pipelineName=name)


def _action_executions(ctx, name: str) -> list:
    return _pages(ctx.client('codepipeline'), 'list_action_executions',
                  'actionExecutionDetails', pipelineName=name)


def _pages(client, operation: str, key: str, **kwargs) -> list:
    """Paginate `operation`, falling back when it has no paginator.

    `can_paginate` first, deliberately: some operations have none, and following "always paginate"
    literally is how a check dies mid-run on a ValueError instead of grading anything.
    """
    out: list = []
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            out.extend(page.get(key) or [])
    else:
        out = getattr(client, operation)(**kwargs).get(key) or []
    return out


def _document(document) -> dict:
    """IAM returns the policy document URL-encoded on some paths and already parsed on others."""
    if isinstance(document, dict):
        return document
    return json.loads(urllib.parse.unquote(document))


def _bucket_keys(s3, bucket: str) -> list:
    keys: list = []
    if not bucket:
        return keys
    try:
        for page in s3.get_paginator('list_objects_v2').paginate(Bucket=bucket):
            keys.extend(o['Key'] for o in page.get('Contents') or [])
    except ClientError as exc:
        # Only NoSuchBucket: this bucket is ours, so an AccessDenied here is a real failure and must
        # not be swallowed into an empty list that reads as "the bucket is empty".
        if exc.response['Error']['Code'] == 'NoSuchBucket':
            return []
        raise
    return sorted(keys)


def _empty_bucket(s3, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains.

    NoSuchBucket is NOT a failure: this also runs from the on_cleanup net after phase 4 destroyed the
    stack, by which point there is no bucket left to empty and nothing has leaked.
    """
    if not bucket:
        return 0
    try:
        for page in s3.get_paginator('list_object_versions').paginate(Bucket=bucket):
            objects = [{'Key': v['Key'], 'VersionId': v['VersionId']}
                       for v in (page.get('Versions') or []) + (page.get('DeleteMarkers') or [])]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={'Objects': objects})
        return len(_bucket_keys(s3, bucket))
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'NoSuchBucket':
            return 0
        raise


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
