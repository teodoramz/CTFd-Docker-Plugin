"""
Load services/docker_service.py without docker-py, and a Docker host whose
container listing behaves like docker-py's ``ContainerCollection.list``
(docker 6.1 and 7.1):

    resp = client.api.containers(all=..., filters=...)      # one call
    if sparse: return [prepare_model(r) for r in resp]       # summaries only
    for r in resp:                                           # else inspect each
        try: containers.append(self.get(r['Id']))
        except NotFound:
            if not ignore_removed: raise

A container removed between the summary call and its inspect (a player's
stop, an expiry) therefore made the whole listing fail with NotFound.

docker_service.py imports only docker, requests and the plugin's own utils,
so it is loaded here as part of a stand-in package (the plugin's root
``__init__.py`` imports CTFd and is not executed).
"""
import importlib
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = 'containers_plugin_under_test'


def _stub_docker():
    try:
        import docker  # noqa: F401  (real docker-py when installed)
        return
    except ImportError:
        pass
    docker = types.ModuleType('docker')
    errors = types.ModuleType('docker.errors')

    class DockerException(Exception):
        pass

    class APIError(DockerException):
        def __init__(self, message='', response=None, explanation=None):
            super().__init__(message)
            self.status_code = getattr(response, 'status_code', None)

    class NotFound(APIError):
        pass

    class ImageNotFound(NotFound):
        pass

    errors.DockerException = DockerException
    errors.APIError = APIError
    errors.NotFound = NotFound
    errors.ImageNotFound = ImageNotFound
    docker.errors = errors
    docker.DockerClient = object
    sys.modules['docker'] = docker
    sys.modules['docker.errors'] = errors


def _stub_requests():
    try:
        import requests  # noqa: F401
        return
    except ImportError:
        pass
    requests = types.ModuleType('requests')
    exceptions = types.ModuleType('requests.exceptions')
    exceptions.ConnectionError = type('ConnectionError', (OSError,), {})
    requests.exceptions = exceptions
    sys.modules['requests'] = requests
    sys.modules['requests.exceptions'] = exceptions


def load_plugin_module(name):
    """Import ``<plugin>/<name>`` (e.g. 'services.docker_service') with its relative imports."""
    _stub_docker()
    _stub_requests()
    if PACKAGE not in sys.modules:
        package = types.ModuleType(PACKAGE)
        package.__path__ = [ROOT]
        sys.modules[PACKAGE] = package
    services = f'{PACKAGE}.services'
    if services not in sys.modules:
        # services/__init__.py imports the CTFd-bound services: skip it
        sub = types.ModuleType(services)
        sub.__path__ = [os.path.join(ROOT, 'services')]
        sys.modules[services] = sub
    return importlib.import_module(f'{PACKAGE}.{name}')


def not_found(message):
    return sys.modules['docker'].errors.NotFound(message)


class FakeContainer:
    """A docker-py Container model: ``attrs`` is the summary (sparse) or the inspect result."""

    def __init__(self, host, attrs):
        self.host = host
        self.attrs = attrs

    @property
    def id(self):
        return self.attrs.get('Id')

    @property
    def labels(self):
        # docker-py raises for sparse models, which have no 'Config'
        try:
            return self.attrs['Config'].get('Labels') or {}
        except KeyError:
            raise sys.modules['docker'].errors.DockerException(
                'Label data is not available for sparse objects')

    def stop(self, timeout=None):
        self.host.removed.append(self.id)
        self.host.containers.pop(self.id, None)

    def remove(self, force=False):
        self.host.containers.pop(self.id, None)


class FakeContainers:
    def __init__(self, host):
        self.host = host
        self.calls = []

    def list(self, all=False, before=None, filters=None, limit=-1, since=None,
             sparse=False, ignore_removed=False):
        self.calls.append({'all': all, 'filters': filters, 'sparse': sparse,
                           'ignore_removed': ignore_removed})
        if self.host.list_error is not None:
            raise self.host.list_error
        resp = self.host.summaries(filters)
        # Something removes containers while the listing is in progress
        for cid in self.host.vanish_during_listing:
            self.host.containers.pop(cid, None)
        if sparse:
            return [FakeContainer(self.host, dict(r)) for r in resp]
        containers = []
        for r in resp:
            try:
                containers.append(self.get(r['Id']))
            except sys.modules['docker'].errors.NotFound:
                if not ignore_removed:
                    raise
        return containers

    def get(self, container_id):
        if self.host.lookup_error is not None:
            raise self.host.lookup_error
        labels = self.host.containers.get(container_id)
        if labels is None:
            raise not_found(f'404 Client Error: Not Found ("No such container: {container_id}")')
        return FakeContainer(self.host, {'Id': container_id, 'State': {'Status': 'running'},
                                         'Config': {'Labels': dict(labels)}})


class FakeNetwork:
    def __init__(self, host, name, labels):
        self.host = host
        self.name = name
        self.attrs = {'Name': name, 'Labels': labels}

    def remove(self):
        self.host.networks.pop(self.name, None)


class FakeNetworks:
    def __init__(self, host):
        self.host = host

    def list(self, filters=None):
        if self.host.network_error is not None:
            raise self.host.network_error
        return [FakeNetwork(self.host, name, labels) for name, labels in self.host.networks.items()]


class FakeDockerHost:
    """Containers {id: labels} plus the knobs a test turns."""

    def __init__(self):
        self.containers = {}
        self.networks = {}
        self.removed = []
        self.vanish_during_listing = []
        self.hide_from_listing = set()  # listed summaries leave these out
        self.list_error = None
        self.lookup_error = None
        self.network_error = None

    def add(self, cid, instance_uuid, deployment='dep1', **extra):
        labels = {'ctfd.managed': 'true', 'ctfd.instance_uuid': instance_uuid}
        if deployment is not None:
            labels['ctfd.deployment'] = deployment
        labels.update(extra)
        self.containers[cid] = labels

    def summaries(self, filters=None):
        wanted = None
        if filters and filters.get('label'):
            wanted = filters['label'].split('=', 1)
        out = []
        for cid, labels in self.containers.items():
            if cid in self.hide_from_listing:
                continue
            if wanted and labels.get(wanted[0]) != wanted[1]:
                continue
            out.append({'Id': cid, 'State': 'running', 'Labels': dict(labels)})
        return out


class FakeClient:
    def __init__(self, host):
        self.containers = FakeContainers(host)
        self.networks = FakeNetworks(host)


def docker_service_for(host, deployment_id='dep1'):
    """A real DockerService wired to the fake host (no daemon involved)."""
    module = load_plugin_module('services.docker_service')
    service = module.DockerService(base_url='unix:///nonexistent/docker.sock',
                                   deployment_id=deployment_id)
    service.client = FakeClient(host)
    service._ping = lambda client: True
    return service
