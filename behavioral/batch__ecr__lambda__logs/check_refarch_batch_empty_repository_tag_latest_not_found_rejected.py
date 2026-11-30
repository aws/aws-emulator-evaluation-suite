"""refarch-batch-empty-repository-tag-latest-not-found-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-batch-empty-repository-tag-latest-not-found-rejected"
GROUP = 'rejection'
SERVICES = ['ecr']


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """An empty ECR repository lists successfully, but a `latest` lookup fails: DescribeImages
    raises ImageNotFoundException while BatchGetImage returns 200 with a `failures` entry.
    """
    ecr = ctx.client('ecr')

    repo = ctx.unique_name('sim2real-refarch-batch-repo-')
    created = ecr.create_repository(repositoryName=repo)['repository']
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo, force=True))

    # Positive control, FIRST: the repository resolves and DescribeImages is implemented.
    control = ecr.describe_images(repositoryName=repo)
    assert control['imageDetails'] == [], (
        f'a freshly created repository reports imageDetails={control["imageDetails"]!r}; this check '
        f'needs an empty repository and the emulator seeded one'
    )
    assert created['imageTagMutability'] == 'MUTABLE', (
        f'imageTagMutability defaulted to {created["imageTagMutability"]!r}, expected MUTABLE'
    )

    code, message = _error(lambda: ecr.describe_images(
        repositoryName=repo, imageIds=[{'imageTag': 'latest'}]))
    expected = (f"The image with imageId {{imageDigest:'null', imageTag:'latest'}} does not exist "
                f"within the repository with name '{repo}' in the registry with id '{ctx.account}'")
    assert (code, message) == ('ImageNotFoundException', expected), (
        f'DescribeImages for tag latest on an empty repository raised {code!r}: {message!r}, '
        f'expected ImageNotFoundException {expected!r} — the repository exists, so a RepositoryNotFoundException or a '
        f'silent empty list both misreport which half of the reference is missing'
    )

    got = ecr.batch_get_image(repositoryName=repo, imageIds=[{'imageTag': 'latest'}])
    assert got['images'] == [], (
        f'BatchGetImage returned images={got["images"]!r} for tag latest on an empty repository'
    )
    assert len(got['failures']) == 1, (
        f'BatchGetImage returned {len(got["failures"])} failures, expected exactly 1'
    )
    assert got['failures'][0]['failureCode'] == 'ImageNotFound', (
        f'BatchGetImage reported failureCode {got["failures"][0]["failureCode"]!r}, expected '
        f'ImageNotFound — unlike DescribeImages this operation must NOT raise, it must report the '
        f'absence structurally in the 200'
    )
    assert got['failures'][0]['imageId'] == {'imageTag': 'latest'}, (
        f'the failure echoed imageId {got["failures"][0]["imageId"]!r}, expected the requested '
        f'{{"imageTag": "latest"}} so the caller can tell which reference failed'
    )

    # The effect is absent: nothing was created by either lookup.
    listed = _list_images(ecr, repo)
    assert listed == [], (
        f'the repository lists {listed!r} after two failed lookups — a failed image lookup must not '
        f'create an image'
    )


def _list_images(ecr, repo: str) -> list:
    """Paginated, so a result cannot be pushed off page one."""
    out = []
    if ecr.can_paginate('list_images'):
        for page in ecr.get_paginator('list_images').paginate(repositoryName=repo):
            out.extend(page['imageIds'])
    else:
        out = ecr.list_images(repositoryName=repo)['imageIds']
    return out


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(
        f'the call SUCCEEDED and returned {result!r}; real AWS rejects it'
    )


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
