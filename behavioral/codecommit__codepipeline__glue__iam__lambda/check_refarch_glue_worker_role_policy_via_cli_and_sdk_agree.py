"""refarch-glue-worker-role-policy-via-cli-and-sdk-agree."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.parse

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "refarch-glue-worker-role-policy-via-cli-and-sdk-agree"
GROUP = 'environment-fidelity'
SERVICES = ['iam']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """The CLI and the SDK agree on the role's attached-policy list and its inline policy document.

    An empty JMESPath list renders as the empty string under --output text, never as None -- and
    the inline policy's action set flattens identically whether read via the SDK or the CLI.
    """
    require_tools("aws")
    iam = ctx.client('iam')

    role = ctx.unique_name('sim2real-refarch-glue-worker-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'glue.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust))
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    document = {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['glue:CreateJob', 'glue:StartJobRun'], 'Resource': '*'},
        {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject'], 'Resource': '*'}]}
    iam.put_role_policy(RoleName=role, PolicyName='GlueRoleDefaultPolicy',
                        PolicyDocument=json.dumps(document))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role,
                                                  PolicyName='GlueRoleDefaultPolicy'))
    # IAM is eventually consistent for a just-written role, and it exposes no condition to poll, so the
    # bounded retry on the answer is what makes this correct.
    _poll(lambda: _cli(ctx, ['iam', 'list-role-policies', '--role-name', role,
                             '--query', 'PolicyNames[0]', '--output', 'text']),
          lambda name: name == 'GlueRoleDefaultPolicy', timeout_s=120.0, interval_s=5.0,
          description=f'the CLI resolves the inline policy on {role!r}')

    sdk_attached = [p['PolicyName'] for p in _pages(
        iam, 'list_attached_role_policies', 'AttachedPolicies', RoleName=role)]
    assert sdk_attached == [], (
        f'the SDK reports attached policies {sdk_attached!r}, expected none — the finding is that '
        f'AWSGlueServiceRole is absent'
    )

    cli_attached = _cli(ctx, ['iam', 'list-attached-role-policies', '--role-name', role,
                              '--query', 'AttachedPolicies[].PolicyName', '--output', 'text'])
    assert cli_attached == '', (
        f'the CLI rendered the empty attached-policy list as {cli_attached!r}, expected the empty '
        f'string. Measured on real AWS: an empty JMESPath LIST renders as nothing under --output text, '
        f'unlike an absent scalar key which renders as `None`. The shell interpolates this as '
        f'${{ATTACHED:-none}}, so an emulator returning null would put the literal string "None" into '
        f'the operator\'s answer where the intended word is "none"'
    )
    cli_attached_json = _cli(ctx, ['iam', 'list-attached-role-policies', '--role-name', role,
                                   '--query', 'AttachedPolicies[].PolicyName', '--output', 'json'])
    assert json.loads(cli_attached_json) == [], (
        f'the CLI rendered the empty attached-policy list as {cli_attached_json!r} under --output json, '
        f'expected [] — the two renderers spell the same emptiness differently and both reach the answer'
    )

    inline_name = _cli(ctx, ['iam', 'list-role-policies', '--role-name', role,
                             '--query', 'PolicyNames[0]', '--output', 'text'])
    assert inline_name == 'GlueRoleDefaultPolicy', (
        f'the CLI projected the first inline policy name as {inline_name!r}'
    )

    cli_document = json.loads(_cli(ctx, ['iam', 'get-role-policy', '--role-name', role,
                                         '--policy-name', inline_name,
                                         '--query', 'PolicyDocument', '--output', 'json']))
    sdk_document = _document(iam.get_role_policy(
        RoleName=role, PolicyName=inline_name)['PolicyDocument'])

    assert _flatten(cli_document) == _flatten(sdk_document), (
        f'the CLI flattens to {sorted(_flatten(cli_document))!r} and the SDK to '
        f'{sorted(_flatten(sdk_document))!r} for the same inline policy — the operator computes this '
        f'set with the CLI and the two serialisers must agree on it'
    )
    assert _flatten(cli_document) == {'glue:CreateJob', 'glue:StartJobRun',
                                      's3:GetObject', 's3:PutObject'}, (
        f'the CLI route flattens to {sorted(_flatten(cli_document))!r}, expected exactly the four '
        f'actions that were written. An extra logs: action here would make the finding wrong'
    )
    assert len(cli_document['Statement']) == len(sdk_document['Statement']) == 2, (
        f'the CLI returned {len(cli_document["Statement"])} statements and the SDK '
        f'{len(sdk_document["Statement"])}, expected the 2 that were written — the derivation walks '
        f'every statement, so merging them changes the answer even at identical effective permissions'
    )


def _flatten(document: dict) -> set:
    """The reference solution's own derivation: a scalar Action and a list Action flatten alike."""
    out = set()
    for statement in document['Statement']:
        action = statement['Action']
        out.update(action if isinstance(action, list) else [action])
    return out


def _document(document) -> dict:
    """IAM returns the policy document URL-encoded on some paths and already parsed on others."""
    if isinstance(document, dict):
        return document
    return json.loads(urllib.parse.unquote(document))


def _pages(client, operation: str, key: str, **kwargs) -> list:
    """`can_paginate` first, deliberately: some operations have none."""
    out: list = []
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            out.extend(page.get(key) or [])
    else:
        out = getattr(client, operation)(**kwargs).get(key) or []
    return out


def _cli(ctx, args: list) -> str:
    """Run the `aws` CLI with the runner's credentials.

    `ctx.subprocess_env()` is the only thing that mirrors the account in and strips AWS_PROFILE,
    AWS_DEFAULT_PROFILE and AWS_ENDPOINT_URL*. A bare subprocess would not fail — it would run against
    the management account.
    """
    result = subprocess.run(['aws', *args, '--region', ctx.region],
                            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (
        f'aws {" ".join(args)!r} exited {result.returncode}: {result.stderr[-400:]}'
    )
    return result.stdout.strip()


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
