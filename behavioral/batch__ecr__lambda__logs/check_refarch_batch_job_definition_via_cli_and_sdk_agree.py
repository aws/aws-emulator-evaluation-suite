"""refarch-batch-job-definition-via-cli-and-sdk-agree."""
from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "refarch-batch-job-definition-via-cli-and-sdk-agree"
GROUP = 'environment-fidelity'
SERVICES = ['batch', 'ecr']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """The `aws` CLI's `--query`/`--output` renderers agree with the SDK on an untagged image and an
    absent `logConfiguration` — evidence a static wire transcript cannot carry, since the same
    absence renders as the literal `null` under `--output json` and `None` under `--output text`.
    """
    require_tools('aws')
    ecr = ctx.client('ecr')
    batch = ctx.client('batch')
    iam = ctx.client('iam')

    repo = ctx.unique_name('sim2real-refarch-batch-repo-')
    uri = ecr.create_repository(
        repositoryName=repo, tags=[{'Key': 'sim2real', 'Value': CHECK}])['repository']['repositoryUri']
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo, force=True))

    exec_role = _execution_role(ctx, iam)
    name = ctx.unique_name('sim2real-refarch-batch-jd-')
    reg = batch.register_job_definition(
        jobDefinitionName=name, type='container', platformCapabilities=['FARGATE'],
        tags={'sim2real': CHECK},
        containerProperties={'image': uri, 'executionRoleArn': exec_role,
                             'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                                      {'type': 'MEMORY', 'value': '512'}]})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))
    arn = reg['jobDefinitionArn']

    sdk = batch.describe_job_definitions(jobDefinitions=[arn])['jobDefinitions'][0]
    sdk_image = sdk['containerProperties']['image']

    cli_image = _cli(ctx, ['batch', 'describe-job-definitions', '--job-definitions', arn,
                           '--query', 'jobDefinitions[0].containerProperties.image',
                           '--output', 'text'])
    assert cli_image == uri, (
        f'the CLI projected the image as {cli_image!r}, expected the untagged {uri!r}. `None` here '
        f'means the projection found nothing; a value ending in :latest means the stored reference '
        f'was normalised, and either way a shell script would interpolate it into the answer'
    )
    assert cli_image == sdk_image, (
        f'the CLI reports image {cli_image!r} and the SDK reports {sdk_image!r} for the same job '
        f'definition — two serialisers over one document must agree'
    )

    cli_logconf = _cli(ctx, ['batch', 'describe-job-definitions', '--job-definitions', arn,
                             '--query', 'jobDefinitions[0].containerProperties.logConfiguration',
                             '--output', 'json'])
    assert 'logConfiguration' not in sdk['containerProperties'], (
        f'the SDK reports logConfiguration={sdk["containerProperties"]["logConfiguration"]!r}; this '
        f'check needs logConfiguration absent, as the job definition was registered'
    )
    assert cli_logconf == 'null', (
        f'the CLI rendered the absent logConfiguration as {cli_logconf!r}, expected the literal '
        f'"null". Measured on real AWS: a JMESPath projection that resolves to nothing renders as '
        f'`null` under --output json and as `None` under --output text, and a shell script '
        f'interpolates whichever it gets straight into the operator\'s answer. An emulator that '
        f'renders `{{}}` here would report a logConfiguration that exists and is empty, which is the '
        f'document in which log routing looks configured'
    )
    cli_logconf_text = _cli(ctx, ['batch', 'describe-job-definitions', '--job-definitions', arn,
                                  '--query',
                                  'jobDefinitions[0].containerProperties.logConfiguration',
                                  '--output', 'text'])
    assert cli_logconf_text == 'None', (
        f'the CLI rendered the absent logConfiguration as {cli_logconf_text!r} under --output text, '
        f'expected the literal "None" — the two renderers spell the same absence differently and both '
        f'spellings reach the answer'
    )

    cli_revision = _cli(ctx, ['batch', 'describe-job-definitions', '--job-definitions', arn,
                              '--query', 'jobDefinitions[0].revision', '--output', 'text'])
    assert cli_revision == str(sdk['revision']), (
        f'the CLI reports revision {cli_revision!r} and the SDK reports {sdk["revision"]!r}'
    )

    cli_reqs = json.loads(_cli(ctx, [
        'batch', 'describe-job-definitions', '--job-definitions', arn,
        '--query', 'jobDefinitions[0].containerProperties.resourceRequirements',
        '--output', 'json']))
    assert cli_reqs == sdk['containerProperties']['resourceRequirements'], (
        f'the CLI projected resourceRequirements {cli_reqs!r} and the SDK holds '
        f'{sdk["containerProperties"]["resourceRequirements"]!r} — a list of maps must survive both '
        f'serialisers identically'
    )


def _cli(ctx, args: list) -> str:
    """Run the `aws` CLI with the runner's credentials.

    `ctx.subprocess_env()` is the only thing that mirrors the account in and strips AWS_PROFILE,
    AWS_DEFAULT_PROFILE and AWS_ENDPOINT_URL*. A bare subprocess would not fail — it would run
    against the management account.
    """
    result = subprocess.run(['aws', *args, '--region', ctx.region],
                            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (
        f'aws {" ".join(args)!r} exited {result.returncode}: {result.stderr[-400:]}'
    )
    return result.stdout.strip()


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name('sim2real-refarch-batch-exec-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'ecs-tasks.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    policy = 'arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy'
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy))
    # IAM exposes no API that says a fresh role is usable by another service; poll the one condition
    # it does expose, the attachment reading back, under a bounded deadline.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else min(60.0, left))
    while True:
        attached = iam.list_attached_role_policies(RoleName=name)['AttachedPolicies']
        if any(p['PolicyArn'] == policy for p in attached):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f'{policy} never read back as attached to role {name}')
        time.sleep(2)
    return arn


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
