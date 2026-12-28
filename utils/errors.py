"""
Errors whose message is safe to show to a player, each with the HTTP status
the player API should answer with. Anything else is an internal error: it is
logged, and the player gets a generic message.
"""


class ContainerError(Exception):
    """Base class: expected, player-facing failure."""
    status_code = 400
    #: Short machine-readable reason in the JSON answer (None: not sent)
    code = None
    #: Seconds a client should wait before asking again (Retry-After header)
    retry_after = None


class ChallengeUnavailable(ContainerError):
    """Challenge does not exist, is hidden/locked, or its prerequisites are unmet."""
    status_code = 404


class ChallengeLocked(ContainerError):
    """Visible challenge whose CTFd prerequisites are not solved yet."""
    status_code = 403


class AlreadySolved(ContainerError):
    status_code = 409


class ContainerLimitReached(ContainerError):
    """The account already runs its maximum number of instances."""
    status_code = 403


class StartInProgress(ContainerError):
    """Another start for the same account is running right now."""
    status_code = 429
    retry_after = 3


class StoppedDuringStart(ContainerError):
    """
    A stop (Terminate, Restart, expiry, admin) reached the instance while it
    was still starting. The stop wins: the start removes what it created and
    answers with this instead of a running instance.
    """
    status_code = 409
    code = 'stopped'


class ProvisioningBusy(ContainerError):
    """
    The global provisioning throttle is saturated. The challenge page waits
    in the queue: it asks again after Retry-After seconds.
    """
    status_code = 503
    code = 'busy'
    retry_after = 3


class DockerUnavailable(ContainerError):
    """The Docker host cannot be reached at the moment."""
    status_code = 503
    code = 'docker_unavailable'
    retry_after = 30


class RenewalLimitReached(ContainerError):
    status_code = 409


class TeamRequired(ContainerError):
    """Team mode: the user is not on a team, so there is no account to act for."""
    status_code = 403


class ImageMissing(ContainerError):
    """
    What a player is told when the challenge's image is not on the Docker
    host. No Retry-After: only an organiser can fix it.
    """
    status_code = 503
    code = 'image_missing'


IMAGE_MISSING_MESSAGE = 'This challenge is not available right now. Please tell an organiser.'


class ImageNotAvailable(Exception):
    """
    The image is not on the Docker host, with its name: for the log, the
    audit entry, the alert and the dry run. Not a ContainerError - players
    get ImageMissing instead.
    """

    def __init__(self, image):
        super().__init__(f"Docker image '{image}' is not available on the Docker host. "
                         f"Pull it first (docker pull {image})")
        self.image = image
