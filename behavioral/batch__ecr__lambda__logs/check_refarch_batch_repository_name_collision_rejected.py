"""refarch-batch-repository-name-collision-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-batch-repository-name-collision-rejected"
GROUP = 'rejection'
SERVICES = ['ecr']

#: A second, region-pinned ECR registry distinct from `ctx.region` — the point under test is that
#: the collision guard does not reach across regions, so the control deliberately pins one.
_OTHER_REGION = {'us-west-2': 'us-east-1'}


def _other_region(region: str) -> str:
    return _OTHER_REGION.get(region, 'us-west-2')


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """A second CreateRepository under a taken name is rejected with the exact AWS message, leaving
    the first repository's URI, mutability and images unchanged; the identical name then succeeds in
    another region, since the collision guard is scoped per account per region, not account-wide.
    """
    ecr = ctx.client('ecr')

    name = ctx.unique_name('sim2real-refarch-batch-repo-')
    first = ecr.create_repository(repositoryName=name,
                                  imageTagMutability='IMMUTABLE')['repository']
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))

    code, message = _error(lambda: ecr.create_repository(repositoryName=name))
    expected_message = (
        f"The repository with name '{name}' already exists in the registry with id "
        f"'{ctx.account}'"
    )
    assert (code, message) == ('RepositoryAlreadyExistsException', expected_message), (
        f'a second CreateRepository under {name!r} raised ({code!r}, {message!r}), expected '
        f'(\'RepositoryAlreadyExistsException\', {expected_message!r})'
    )

    # The effect is absent: the rejected create did not alter or replace the first repository.
    after = ecr.describe_repositories(repositoryNames=[name])['repositories']
    assert len(after) == 1, (
        f'the account holds {len(after)} repositories named {name!r} after a rejected duplicate '
        f'create, expected exactly 1'
    )
    assert after[0]['repositoryUri'] == first['repositoryUri'], (
        f'the repository URI changed from {first["repositoryUri"]!r} to '
        f'{after[0]["repositoryUri"]!r} — the URI is what the job definition holds, so a rejected '
        f'create that rewrites it would silently repoint the job'
    )
    assert after[0]['imageTagMutability'] == 'IMMUTABLE', (
        f'imageTagMutability is {after[0]["imageTagMutability"]!r} after the rejected duplicate, '
        f'expected the IMMUTABLE that was set. The second call sent no imageTagMutability at all, so '
        f'an emulator that applies its MUTABLE default here has let a rejected create overwrite '
        f'configuration'
    )
    assert _list_images(ecr, name) == [], (
        f'the repository lists images {_list_images(ecr, name)!r} after a rejected create'
    )

    # Neighbouring behaviour: the identical name, same account, is free in another region — the
    # registry that CreateRepository checks for a collision is per account PER REGION.
    other_region = _other_region(ctx.region)
    ecr_other = ctx.client('ecr', region=other_region)
    other = ecr_other.create_repository(repositoryName=name)['repository']
    ctx.on_cleanup(lambda: ecr_other.delete_repository(repositoryName=name, force=True))
    assert other['repositoryName'] == name, (
        f'the {other_region} create under the taken name came back named '
        f'{other["repositoryName"]!r}, expected {name!r} — a region-scoped registry must accept the '
        f'name the home region just refused'
    )
    assert other['repositoryArn'] != first['repositoryArn'] and (
        other['repositoryUri'] != first['repositoryUri']), (
        f'the {other_region} repository shares its identity with the {ctx.region} one '
        f'(arn={other["repositoryArn"]!r}, uri={other["repositoryUri"]!r}) — two regions must not '
        f'collapse to the one repository the home-region call was rejected for'
    )
    assert f':{other_region}:' in other['repositoryArn'], (
        f"the {other_region} repository's arn {other['repositoryArn']!r} does not name that region"
    )


def _list_images(ecr, repo: str) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    out: list = []
    if ecr.can_paginate('list_images'):
        for page in ecr.get_paginator('list_images').paginate(repositoryName=repo):
            out.extend(page['imageIds'])
    else:
        out = ecr.list_images(repositoryName=repo)['imageIds']
    return out


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response['Error']
        return err['Code'], err['Message']
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
