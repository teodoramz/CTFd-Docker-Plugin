"""
Per-account concurrent-instance limit.
"""


def parse_limit(raw, default=3) -> int:
    """Configured limit as a positive int (bad or missing values give the default)."""
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value >= 1 else default


def limit_message(active_names, max_containers):
    """
    Player-facing message when an account cannot start another instance.

    Args:
        active_names: names of the challenges whose instances hold the
            account's slots (most recent first)
        max_containers: configured per-account limit

    Returns:
        None when a new instance may start, otherwise the message.
    """
    if len(active_names) < max_containers:
        return None

    if max_containers == 1:
        name = active_names[0] if active_names else 'your active container'
        return (f'You have one container running already. Stop "{name}" '
                f'before starting another challenge.')

    listing = ', '.join(f'"{n}"' for n in active_names)
    message = f'You have reached the maximum number of concurrent containers ({max_containers}).'
    if listing:
        message += f' Active: {listing}. Stop one to start another.'
    return message
