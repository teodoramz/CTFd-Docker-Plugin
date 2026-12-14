"""
The reconcile job (database <-> Docker), without Docker or the database:
services/container_service.py passes in the listing, the instance rows and
the calls that act. Kept here so its safety rules are unit-tested.

Safety rules:
- A listing that failed is None, never an empty list, and the whole run is
  skipped: "could not list" must not read as "no container is alive".
- An instance counts as dead only when its containers are missing from two
  consecutive successful listings AND a lookup of each of its containers by
  id says one of them is gone. A lookup that fails (Docker unreachable)
  decides nothing.
- A container is an orphan only when no active instance (running, pending,
  provisioning, stopping) claims it. The rows are read after the listing,
  in one query, so a container that is in the listing always has its row by
  then.
"""
import logging
from datetime import timedelta

logger = logging.getLogger(__name__)

#: Instance states whose containers must be left alone
ACTIVE_STATES = ('running', 'pending', 'provisioning', 'stopping')

#: Successful listings in a row an instance must be missing from
MISSES_TO_CONFIRM = 2


def container_labels(container) -> dict:
    """
    Labels of a docker-py container model. Works for sparse models (list
    summaries carry "Labels" at the top level) and for inspected ones
    ("Config.Labels"); docker-py's own ``.labels`` raises on sparse models.
    """
    attrs = getattr(container, 'attrs', None) or {}
    labels = attrs.get('Labels')
    if labels is None:
        labels = (attrs.get('Config') or {}).get('Labels')
    return labels or {}


def instance_uuid_of(container):
    return container_labels(container).get('ctfd.instance_uuid')


def owned_containers(containers, deployment_id):
    """
    The containers of this deployment. Containers without the deployment
    label were created before it existed and count as ours.
    """
    if not deployment_id:
        return list(containers)
    return [c for c in containers
            if container_labels(c).get('ctfd.deployment') in (None, '', deployment_id)]


def expected_container_ids(instance):
    """Every container id an instance needs (compose: all services)."""
    if getattr(instance, 'container_ids', None):
        return [cid for cid in instance.container_ids if cid]
    return [instance.container_id] if getattr(instance, 'container_id', None) else []


def containers_alive(instance, container_exists):
    """
    Look each container of the instance up by id.

    Returns True when all exist, False when at least one is gone, None when
    a lookup could not answer (Docker unreachable): then nothing is decided.
    """
    ids = expected_container_ids(instance)
    if not ids:
        return False
    unknown = False
    for cid in ids:
        exists = container_exists(cid)
        if exists is False:
            return False
        if exists is None:
            unknown = True
    return None if unknown else True


class MissingTracker:
    """
    Remembers which running instances were missing from the last successful
    listings. ``observe`` is called once per successful listing; an instance
    is confirmed once it was missing ``required`` listings in a row. A
    listing that failed is not an observation: it neither confirms nor
    clears anything.
    """

    def __init__(self, required=MISSES_TO_CONFIRM):
        self.required = max(1, int(required))
        self._listings = 0
        self._misses = {}  # uuid -> (number of the last listing it was missing from, misses in a row)

    def observe(self, missing_uuids):
        self._listings += 1
        now = self._listings
        current = {}
        for uuid in missing_uuids:
            last, count = self._misses.get(uuid, (None, 0))
            current[uuid] = (now, count + 1 if last == now - 1 else 1)
        # Instances that were listed (or are no longer running) start over
        self._misses = current
        return {uuid for uuid, (_, count) in current.items() if count >= self.required}

    def forget(self, uuid):
        self._misses.pop(uuid, None)

    def misses(self, uuid):
        return self._misses.get(uuid, (None, 0))[1]


def reconcile(listing, instances, tracker, container_exists, mark_dead, remove_container,
              now, grace_seconds=60, networks=None, remove_network=None, log=logger):
    """
    One reconcile run.

    Args:
        listing: containers of this deployment, or None when listing failed
        instances: rows in ACTIVE_STATES, read after the listing
        tracker: MissingTracker kept between runs
        container_exists: callable(id) -> True / False / None (unknown)
        mark_dead: callable(instance) for an instance whose container died
        remove_container: callable(container) for an orphaned container
        now: naive UTC datetime (as stored on the rows)
        grace_seconds: instances started more recently are never judged
        networks: per-instance networks (None: listing failed, skip them)
        remove_network: callable(network)

    Returns:
        {'skipped': bool, 'dead': [uuid], 'suspected': [uuid],
         'orphans': [container id], 'networks': [network name]}
    """
    result = {'skipped': False, 'dead': [], 'suspected': [], 'orphans': [], 'networks': []}
    if listing is None:
        log.warning("Reconcile skipped: listing the Docker containers failed "
                    "(no instance is marked dead on a failed listing)")
        result['skipped'] = True
        return result

    live_counts = {}
    for container in listing:
        uuid = instance_uuid_of(container)
        if uuid:
            live_counts[uuid] = live_counts.get(uuid, 0) + 1

    active_uuids = {i.uuid for i in instances}
    cutoff = now - timedelta(seconds=grace_seconds)

    # 1. Running instances with missing containers. A compose instance needs
    # every service: one missing service counts as missing.
    missing = []
    for instance in instances:
        if instance.status != 'running':
            continue
        expected = len(instance.container_ids) if instance.container_ids else 1
        if (live_counts.get(instance.uuid, 0) < expected
                and instance.started_at and instance.started_at < cutoff):
            missing.append(instance)

    confirmed = tracker.observe(i.uuid for i in missing)
    for instance in missing:
        if instance.uuid not in confirmed:
            result['suspected'].append(instance.uuid)
            log.info(f"Reconcile: container(s) of instance {instance.uuid} not in the listing; "
                     f"checking again at the next run")
            continue
        alive = containers_alive(instance, container_exists)
        if alive is None:
            result['suspected'].append(instance.uuid)
            log.warning(f"Reconcile: cannot look up the container(s) of instance {instance.uuid}; "
                        f"left running")
            continue
        tracker.forget(instance.uuid)
        if alive:
            log.warning(f"Reconcile: instance {instance.uuid} was missing from two listings but "
                        f"its container(s) exist; left running")
            continue
        log.warning(f"Container(s) for instance {instance.uuid} died unexpectedly - marking stopped")
        try:
            mark_dead(instance)
            result['dead'].append(instance.uuid)
        except Exception as e:
            log.error(f"Failed to mark dead instance {instance.uuid}: {e}")

    # 2. Containers no active instance claims -> orphans
    for container in listing:
        uuid = instance_uuid_of(container)
        if uuid and uuid not in active_uuids:
            cid = getattr(container, 'id', '') or ''
            log.warning(f"Removing orphaned container {cid[:12]} (instance {uuid})")
            try:
                remove_container(container)
                result['orphans'].append(cid)
            except Exception as e:
                log.warning(f"Could not remove orphaned container {cid[:12]}: {e}")

    # 3. Per-instance (compose) networks no active instance claims
    if networks is not None and remove_network is not None:
        for network in networks:
            attrs = getattr(network, 'attrs', None) or {}
            uuid = (attrs.get('Labels') or {}).get('ctfd.instance_uuid')
            if uuid and uuid not in active_uuids:
                try:
                    remove_network(network)
                    result['networks'].append(getattr(network, 'name', ''))
                except Exception:
                    # Still has containers attached (being removed) - next run
                    pass

    return result
