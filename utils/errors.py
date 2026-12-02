"""
Errors whose message is safe to show to a player, each with the HTTP status
the player API should answer with. Anything else is an internal error: it is
logged, and the player gets a generic message.
"""


class ContainerError(Exception):
    """Base class: expected, player-facing failure."""
    status_code = 400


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


class ProvisioningBusy(ContainerError):
    """The global provisioning throttle is saturated."""
    status_code = 503


class DockerUnavailable(ContainerError):
    """The Docker host cannot be reached at the moment."""
    status_code = 503


class RenewalLimitReached(ContainerError):
    status_code = 409
