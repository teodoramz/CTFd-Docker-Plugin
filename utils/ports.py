"""
Labelled ports: what an instance exposes and how players connect to it.

Admins write a comma-separated list, each entry ``label:port:protocol``::

    terminal:7681:http, ssh:22:ssh, web:80:http

Shorter forms are accepted: ``port``, ``port:protocol`` and ``label:port``.
The legacy forms ``80,22`` (internal_ports) and a single internal_port keep
working; missing parts get defaults:

* protocol: from the port when several ports are listed and the port is
  well known (22 ssh, 80 http, 443 https), otherwise from the challenge's
  connection type (http/web -> http, https/url -> https, ssh -> ssh,
  anything else -> tcp);
* label: ``web`` for http/https, ``ssh``, ``tcp``; ``web_8080`` style when
  several entries would get the same default.

Labels are short (1-20 characters: letters, digits, ``_`` and ``-``; spaces
are stored as ``_``) and players see underscores as spaces, so
``web_shell`` reads "web shell". The order the admin wrote is the order
players see.

Protocols: http, https, ssh, tcp (``nc`` is accepted as tcp).
"""
import re

PROTOCOLS = ('http', 'https', 'ssh', 'tcp')
PROTOCOL_ALIASES = {'nc': 'tcp'}
CONNECTION_TYPE_PROTOCOL = {
    'http': 'http', 'web': 'http', 'https': 'https', 'url': 'https',
    'ssh': 'ssh', 'tcp': 'tcp', 'nc': 'tcp',
}
WELL_KNOWN_PORTS = {22: 'ssh', 80: 'http', 443: 'https'}
DEFAULT_LABELS = {'http': 'web', 'https': 'web', 'ssh': 'ssh', 'tcp': 'tcp'}
MAX_ENDPOINTS = 8
MAX_LABEL = 20
DEFAULT_SSH_USERNAME = 'ctf'

_LABEL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,%d}$' % (MAX_LABEL - 1))
_DIGITS = re.compile(r'^\d+$')


class PortSpecError(ValueError):
    """Invalid port list; the message is meant for the admin."""


def default_protocol(connection_type) -> str:
    return CONNECTION_TYPE_PROTOCOL.get(str(connection_type or '').strip().lower(), 'tcp')


def normalise_label(raw, entry) -> str:
    label = '_'.join(str(raw).split())
    if not _LABEL_RE.match(label):
        raise PortSpecError(
            f'"{entry}": label "{raw}" must be 1-{MAX_LABEL} letters, digits, "_" or "-" '
            f'(spaces become "_"), starting with a letter or digit'
        )
    return label


def label_slug(label) -> str:
    """DNS-safe form of a label (Traefik router names, subdomains)."""
    return label.lower().replace('_', '-')


def label_text(label) -> str:
    """What players see: underscores rendered as spaces."""
    return label.replace('_', ' ')


def _parse_protocol(raw, entry) -> str:
    proto = raw.strip().lower()
    proto = PROTOCOL_ALIASES.get(proto, proto)
    if proto not in PROTOCOLS:
        raise PortSpecError(f'"{entry}": unknown protocol "{raw}" (use {", ".join(PROTOCOLS)})')
    return proto


def _parse_port(raw, entry) -> int:
    if not _DIGITS.match(raw) or not 1 <= int(raw) <= 65535:
        raise PortSpecError(f'"{entry}": port must be a number from 1 to 65535')
    return int(raw)


def parse_entry(entry):
    """
    One entry -> (label or None, port, protocol or None).
    Forms: port | port:protocol | label:port | label:port:protocol
    """
    tokens = [t.strip() for t in entry.split(':')]
    if _DIGITS.match(tokens[0]):
        if len(tokens) > 2:
            raise PortSpecError(f'"{entry}": expected label:port:protocol')
        port = _parse_port(tokens[0], entry)
        proto = _parse_protocol(tokens[1], entry) if len(tokens) == 2 and tokens[1] else None
        return None, port, proto
    if len(tokens) not in (2, 3):
        raise PortSpecError(f'"{entry}": expected label:port:protocol')
    label = normalise_label(tokens[0], entry)
    port = _parse_port(tokens[1], entry)
    proto = _parse_protocol(tokens[2], entry) if len(tokens) == 3 and tokens[2] else None
    return label, port, proto


def resolve_endpoints(items, connection_type, unique_ports=True):
    """
    Fill in default protocols and labels and check uniqueness.

    Args:
        items: list of dicts with 'label' (or None), 'port', 'protocol'
            (or None) and optionally 'service' / 'default_label'
        connection_type: the challenge's connection type (legacy default)
        unique_ports: refuse the same port twice (single-container mode)
    """
    if not items:
        raise PortSpecError('At least one port is required')
    if len(items) > MAX_ENDPOINTS:
        raise PortSpecError(f'At most {MAX_ENDPOINTS} ports per challenge')

    fallback = default_protocol(connection_type)
    several = len(items) > 1
    for item in items:
        if not item.get('protocol'):
            known = WELL_KNOWN_PORTS.get(item['port']) if several else None
            item['protocol'] = known or fallback

    if unique_ports:
        seen = set()
        for item in items:
            if item['port'] in seen:
                raise PortSpecError(f'Port {item["port"]} is listed twice')
            seen.add(item['port'])

    # Default labels: the protocol's name (or the compose service name),
    # suffixed with the port when several entries would share it.
    explicit = {label_slug(i['label']) for i in items if i.get('label')}
    bases = {}
    for item in items:
        if not item.get('label'):
            base = item.get('default_label') or DEFAULT_LABELS[item['protocol']]
            bases.setdefault(label_slug(base), []).append(item)
    for slug, group in bases.items():
        for item in group:
            base = item.get('default_label') or DEFAULT_LABELS[item['protocol']]
            if len(group) == 1 and slug not in explicit:
                item['label'] = base[:MAX_LABEL]
            else:
                suffix = f'_{item["port"]}'
                item['label'] = base[:MAX_LABEL - len(suffix)] + suffix

    seen = set()
    for item in items:
        slug = label_slug(item['label'])
        if slug in seen:
            raise PortSpecError(f'Label "{item["label"]}" is used twice')
        seen.add(slug)

    return [{k: v for k, v in item.items() if k != 'default_label'} for item in items]


def split_entries(text):
    return [e.strip() for e in re.split(r'[,\n]', str(text or '')) if e.strip()]


def parse_port_spec(text, connection_type='ssh'):
    """
    Parse an admin port list into endpoints, in the order written.

    Returns:
        [{'label': str, 'port': int, 'protocol': str}, ...]

    Raises:
        PortSpecError
    """
    items = []
    for entry in split_entries(text):
        label, port, proto = parse_entry(entry)
        items.append({'label': label, 'port': port, 'protocol': proto})
    return resolve_endpoints(items, connection_type)


def format_port_spec(endpoints) -> str:
    """Canonical text stored in port_spec."""
    return ', '.join(f'{e["label"]}:{e["port"]}:{e["protocol"]}' for e in endpoints)


def port_numbers(endpoints) -> str:
    """Numbers-only mirror kept in internal_ports ("80,22")."""
    return ','.join(str(e['port']) for e in endpoints)


def challenge_endpoints(port_spec, internal_ports, internal_port, connection_type):
    """
    Endpoints of a (non-compose) challenge: the labelled spec when set,
    otherwise derived from the legacy columns.
    """
    if port_spec and str(port_spec).strip():
        return parse_port_spec(port_spec, connection_type)
    if internal_ports and str(internal_ports).strip():
        return parse_port_spec(internal_ports, connection_type)
    return parse_port_spec(str(internal_port or 22), connection_type)


def _url_host(host) -> str:
    return f'[{host}]' if ':' in str(host) else str(host)


def endpoint_view(endpoint, host, external_port, ssh_username=None, subdomain_host=None):
    """
    What a player gets for one endpoint:
    {label, protocol, host, port, url | command}

    Args:
        endpoint: parsed endpoint (label, port, protocol)
        host: connection host shown to players
        external_port: published host port (None when routed by subdomain)
        ssh_username: user for the ssh command (default "ctf")
        subdomain_host: full hostname when the endpoint is routed through
            Traefik (http only); the URL is then https://<subdomain_host>/
    """
    proto = endpoint['protocol']
    view = {'label': label_text(endpoint['label']), 'protocol': proto}
    if subdomain_host:
        view.update(host=subdomain_host, port=443, url=f'https://{subdomain_host}/')
        return view

    view.update(host=host, port=external_port)
    if proto == 'http':
        view['url'] = f'http://{_url_host(host)}:{external_port}/'
    elif proto == 'https':
        suffix = '' if int(external_port) == 443 else f':{external_port}'
        view['url'] = f'https://{_url_host(host)}{suffix}/'
    elif proto == 'ssh':
        user = ssh_username or DEFAULT_SSH_USERNAME
        view['command'] = f'ssh {user}@{host} -p {external_port}'
    else:
        view['command'] = f'nc {host} {external_port}'
    return view


def ports_map_key(endpoint) -> str:
    """Key of an endpoint in instance.connection_ports ("80", or "svc:80" for compose)."""
    if endpoint.get('service'):
        return f'{endpoint["service"]}:{endpoint["port"]}'
    return str(endpoint['port'])


def endpoints_from_ports_map(endpoints, ports_map, host, ssh_username=None):
    """
    Player endpoints for an instance that stored only its ports map (created
    before labelled ports): match the challenge's endpoints to the published
    ports. Returns None when they do not line up (e.g. subdomain instances),
    so the caller can fall back to the legacy display.
    """
    if not ports_map or not host:
        return None
    views = []
    for endpoint in endpoints:
        external = ports_map.get(ports_map_key(endpoint))
        if external is None:
            return None
        views.append(endpoint_view(endpoint, host, int(external), ssh_username))
    return views


def challenge_port_fields(data, connection_type, current_internal_port=None):
    """
    Port columns to store for a single-container challenge, from submitted
    form/API fields.

    The first non-empty of ``port_spec``, ``internal_ports`` and
    ``internal_port`` wins (older API clients and CSV files send the legacy
    fields). Returns None when none of these keys was submitted (nothing to
    change), else {'port_spec', 'internal_ports', 'internal_port'}:
    port_spec holds the canonical labelled list, internal_ports the
    numbers-only mirror ("80,22") and internal_port the first port, so code
    that only knows the legacy columns keeps working.

    Raises:
        PortSpecError
    """
    keys = ('port_spec', 'internal_ports', 'internal_port')
    if not any(k in data for k in keys):
        return None
    text = next((str(data[k]).strip() for k in keys
                 if data.get(k) is not None and str(data[k]).strip()), '')
    if not text:
        if current_internal_port is None:
            raise PortSpecError('At least one port is required')
        text = str(current_internal_port)
    endpoints = parse_port_spec(text, connection_type)
    return {
        'port_spec': format_port_spec(endpoints),
        'internal_ports': port_numbers(endpoints),
        'internal_port': endpoints[0]['port'],
    }


def connection_payload(host, port, ports, connection_info, endpoints=None):
    """
    The ``connection`` object of the player API (/request, /info, /restart).

    ``endpoints`` is the ordered list of {label, protocol, host, port,
    url | command}; the older keys stay for existing clients.
    """
    info = connection_info or {}
    return {
        'host': host,
        'port': port,
        'ports': ports,
        'type': info.get('type', 'ssh'),
        'info': info.get('info', ''),
        'urls': info.get('urls'),
        'endpoints': endpoints if endpoints is not None else info.get('endpoints'),
    }
