"""
Redis Service - Handle container expiration with Redis TTL
"""
import logging
import json
import threading
import time
from datetime import datetime, timedelta
from CTFd.cache import cache

from ..utils.backoff import Backoff
from ..utils.joblock import claim_once

logger = logging.getLogger(__name__)

#: How long the first worker's claim on an expired instance blocks the others
EXPIRY_CLAIM_TTL = 120


def raw_redis_client():
    """CTFd's Redis client, or None when CTFd runs without Redis."""
    try:
        client = getattr(cache.cache, '_write_client', None)
    except Exception:
        return None
    return client if client is not None and hasattr(client, 'pipeline') else None


class RedisExpirationService:
    """
    Service to handle container expiration using Redis keyspace notifications
    
    This is more accurate than polling database every minute:
    - Containers are killed EXACTLY when they expire
    - No polling overhead
    - Survives CTFd restarts (Redis is persistent)
    """
    
    def __init__(self, app, container_service_getter):
        """
        Args:
            app: Flask application instance
            container_service_getter: Callable that returns ContainerService
                                     (needed to avoid circular dependency)
        """
        self.app = app
        self.container_service_getter = container_service_getter
        self._listener_thread = None
        self._running = False
        
        # Get Redis client from CTFd's cache
        try:
            self.redis = cache.cache._write_client if hasattr(cache.cache, '_write_client') else cache.cache
            logger.info("Redis client initialized for expiration service")
        except Exception as e:
            logger.error(f"Failed to get Redis client: {e}")
            self.redis = None
    
    def schedule_expiration(self, instance_uuid: str, expires_in_seconds: int):
        """
        Schedule a container to be killed when it expires
        
        Args:
            instance_uuid: Container instance UUID
            expires_in_seconds: How many seconds until expiration
        """
        if not self.redis:
            logger.warning("Redis not available, falling back to database polling")
            return
        
        try:
            key = f"container:expire:{instance_uuid}"
            
            # Set key with TTL - when it expires, we get notification
            self.redis.setex(
                key,
                expires_in_seconds,
                json.dumps({
                    'instance_uuid': instance_uuid,
                    'scheduled_at': datetime.utcnow().isoformat()
                })
            )
            
            logger.info(f"Scheduled expiry: container {instance_uuid} will expire in {expires_in_seconds}s ({expires_in_seconds//60}m {expires_in_seconds%60}s)")
        except Exception as e:
            logger.error(f"Failed to schedule expiration for {instance_uuid}: {e}")
    
    def cancel_expiration(self, instance_uuid: str):
        """
        Cancel scheduled expiration (when container is manually stopped)
        
        Args:
            instance_uuid: Container instance UUID
        """
        if not self.redis:
            return
        
        try:
            key = f"container:expire:{instance_uuid}"
            self.redis.delete(key)
            logger.info(f"Cancelled expiration for {instance_uuid}")
        except Exception as e:
            logger.error(f"Failed to cancel expiration for {instance_uuid}: {e}")
    
    def extend_expiration(self, instance_uuid: str, additional_seconds: int):
        """
        Extend expiration time (when container is renewed)
        
        Args:
            instance_uuid: Container instance UUID
            additional_seconds: How many more seconds to add
        """
        if not self.redis:
            return
        
        try:
            key = f"container:expire:{instance_uuid}"
            
            # Get current TTL
            current_ttl = self.redis.ttl(key)
            if current_ttl and current_ttl > 0:
                # Extend TTL
                new_ttl = current_ttl + additional_seconds
                self.redis.expire(key, new_ttl)
                logger.info(f"Extended expiration for {instance_uuid} by {additional_seconds}s (new TTL: {new_ttl}s)")
            else:
                # Key missing (Redis restarted, or scheduling failed earlier):
                # re-create it from the instance's expiry instead of doing
                # nothing, so the renewed instance still expires on time.
                from ..models.instance import ContainerInstance
                instance = ContainerInstance.query.filter_by(uuid=instance_uuid).first()
                remaining = int((instance.expires_at - datetime.utcnow()).total_seconds()) if instance else 0
                self.schedule_expiration(instance_uuid, max(remaining, int(additional_seconds)))
        except Exception as e:
            logger.error(f"Failed to extend expiration for {instance_uuid}: {e}")
    
    def start_listener(self):
        """
        Start listening for Redis keyspace notifications
        
        This runs in a background thread and triggers container cleanup
        when Redis keys expire
        """
        if not self.redis:
            logger.warning("Redis not available, listener not started")
            return
        
        if self._running:
            logger.warning("Listener already running")
            return
        
        # Expired-key events are needed. Keep the server's setting when it
        # already has them (CONFIG SET is disabled on many managed Redis).
        self._ensure_keyspace_notifications()
        
        # Start listener thread
        self._running = True
        self._listener_thread = threading.Thread(
            target=self._listen_for_expirations,
            daemon=True,
            name='RedisExpirationListener'
        )
        self._listener_thread.start()
        logger.info("Redis expiration listener started")

    def _ensure_keyspace_notifications(self) -> bool:
        try:
            current = self.redis.config_get('notify-keyspace-events') or {}
            flags = current.get('notify-keyspace-events', '') or ''
            if isinstance(flags, bytes):
                flags = flags.decode()
            if 'x' in flags and ('E' in flags or 'A' in flags):
                return True
        except Exception:
            pass
        try:
            self.redis.config_set('notify-keyspace-events', 'Ex')
            logger.info("Enabled Redis keyspace notifications (Ex)")
            return True
        except Exception as e:
            logger.warning(
                f"Could not enable Redis keyspace notifications ({e}); start Redis with "
                f"--notify-keyspace-events Ex. The 1-minute sweep still expires containers."
            )
            return False
    
    def stop_listener(self):
        """Stop the listener thread"""
        self._running = False
        if self._listener_thread:
            self._listener_thread.join(timeout=5)
            logger.info("Stopped Redis expiration listener")
    
    def _listen_for_expirations(self):
        """
        Background thread that listens for expired keys and stops the
        matching containers. Reconnects when Redis goes away (restart,
        network blip) instead of dying on the first error, backing off from
        2 s to 60 s; meanwhile the 1-minute sweep keeps expiring containers.
        """
        if not self.redis:
            return

        # Subscribe on the Redis DB index the client actually uses -
        # hardcoding @0 silently breaks expiration if CTFd's REDIS_URL points
        # at another DB.
        db_index = 0
        try:
            db_index = int(self.redis.connection_pool.connection_kwargs.get('db', 0))
        except Exception:
            pass
        channel = f'__keyevent@{db_index}__:expired'
        backoff = Backoff(initial=2, maximum=60)

        while self._running:
            pubsub = None
            try:
                pubsub = self.redis.pubsub()
                pubsub.psubscribe(channel)
                logger.info(f"Listening for Redis key expirations on {channel}")
                backoff.succeeded()

                for message in pubsub.listen():
                    if not self._running:
                        break
                    if message.get('type') != 'pmessage':
                        continue
                    raw = message.get('data')
                    expired_key = raw.decode('utf-8') if isinstance(raw, bytes) else str(raw)
                    if expired_key.startswith('container:expire:'):
                        instance_uuid = expired_key[len('container:expire:'):]
                        logger.info(f"Container {instance_uuid} expired, stopping it")
                        self._handle_expiration(instance_uuid)
            except Exception as e:
                if not self._running:
                    break
                delay = backoff.failed()
                logger.error(f"Redis listener error, reconnecting in {delay:.0f}s: {e}")
                time.sleep(delay)
            finally:
                if pubsub is not None:
                    try:
                        pubsub.close()
                    except Exception:
                        pass
        logger.info("Redis listener thread stopped")
    
    def _handle_expiration(self, instance_uuid: str):
        """
        Handle container expiration
        
        Args:
            instance_uuid: Container instance UUID to kill
        """
        # Every worker receives the event: the first claim handles it
        if not claim_once(self.redis, f"containers:expiry_claim:{instance_uuid}", EXPIRY_CLAIM_TTL):
            logger.info(f"Expiry of {instance_uuid} is handled by another worker")
            return

        # Run in app context
        with self.app.app_context():
            try:
                # Get container service
                container_service = self.container_service_getter()
                if not container_service:
                    logger.error("Container service not available")
                    return
                
                # Import here to avoid circular dependency
                from ..models.instance import ContainerInstance
                
                # Find instance
                instance = ContainerInstance.query.filter_by(uuid=instance_uuid).first()
                
                if not instance:
                    logger.warning(f"Instance {instance_uuid} not found in database")
                    return
                
                if instance.status not in ('running', 'provisioning'):
                    logger.info(f"Instance {instance_uuid} already stopped (status: {instance.status})")
                    return
                
                # Stop the container
                logger.info(f"Stopping expired container {instance_uuid}")
                container_service.stop_instance(instance, user_id=None, reason='expired')
                logger.info(f"Expired container {instance_uuid} stopped")
            
            except Exception as e:
                logger.error(f"Error handling expiration for {instance_uuid}: {e}", exc_info=True)
