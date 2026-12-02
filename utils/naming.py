"""
Docker object names derived from challenge names.
"""
import re


def container_base_name(challenge_name, max_length=40) -> str:
    """
    Lower-case [a-z0-9-] slug of a challenge name, safe as the start of a
    Docker container name (Docker requires [a-zA-Z0-9][a-zA-Z0-9_.-]*).
    Names that slug to nothing ("Ünïcode", "!!!") become "challenge".
    """
    slug = re.sub(r'[^a-z0-9-]', '', str(challenge_name or '').replace(' ', '-').lower())
    slug = re.sub(r'-{2,}', '-', slug).strip('-')[:max_length].rstrip('-')
    return slug or 'challenge'
