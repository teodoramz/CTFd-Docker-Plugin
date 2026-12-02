"""
Port Manager - Manage port allocation
"""
import logging
from CTFd.models import db
from ..models.config import ContainerConfig
from ..utils.port_alloc import choose_ports

#: How long a port stays reserved while a container is being provisioned
#: (covers a slow docker run plus startup verification). Released right
#: after the instance is stored, or when provisioning fails.
PORT_LOCK_TTL = 120

logger = logging.getLogger(__name__)


class PortManager:
    """
    Manage port pool
    
    Ports are configured in config (e.g., 30000-31000)
    This service tracks which ports are in use
    """
    
    def __init__(self, port_range_start=30000, port_range_end=31000):
        """
        Initialize port manager
        
        Args:
            port_range_start: Start of port range (fallback if config not set)
            port_range_end: End of port range (fallback if config not set)
        """
        self._default_start = port_range_start
        self._default_end = port_range_end
    
    def _get_port_range(self):
        """
        Get current port range from config
        
        This is called on each operation to ensure admin changes
        take effect immediately without restart
        """
        config_start = ContainerConfig.get('port_range_start')
        config_end = ContainerConfig.get('port_range_end')
        
        start = int(config_start) if config_start else self._default_start
        end = int(config_end) if config_end else self._default_end
        
        return start, end
    
    @property
    def port_range_start(self):
        """Get current port range start from config"""
        start, _ = self._get_port_range()
        return start
    
    @property
    def port_range_end(self):
        """Get current port range end from config"""
        _, end = self._get_port_range()
        return end
    
    def _get_used_ports(self):
        """Get set of ports currently in use"""
        from ..models.instance import ContainerInstance
        
        # Get all active instances
        instances = db.session.query(ContainerInstance).filter(
            ContainerInstance.status.in_(['running', 'provisioning', 'stopping'])
        ).all()
        
        used_ports = set()
        for instance in instances:
            # Check main port
            if instance.connection_port:
                used_ports.add(instance.connection_port)
            
            # Check extra ports
            if instance.connection_ports:
                try:
                    # connection_ports is {"internal": external}
                    for _, ext_port in instance.connection_ports.items():
                        used_ports.add(int(ext_port))
                except:
                    pass
                    
        return used_ports

    def get_redis_client(self):
        """Get Redis client from CTFd cache"""
        try:
            from CTFd.cache import cache
            return cache.cache._write_client if hasattr(cache.cache, '_write_client') else cache.cache
        except Exception as e:
            logger.warning(f"Failed to get Redis client: {e}")
            return None

    def lock_port(self, port: int, ttl: int = PORT_LOCK_TTL) -> bool:
        """
        Try to lock a port using Redis
        
        Args:
            port: Port to lock
            ttl: Lock TTL in seconds
        
        Returns:
            True if locked successfully, False if already locked
        """
        redis = self.get_redis_client()
        if not redis:
            return True  # If no Redis, assume we can use it (fallback to DB check only)
            
        key = f"port_lock:{port}"
        try:
            # setnx (set if not exists)
            return redis.set(key, "locked", ex=ttl, nx=True)
        except Exception as e:
            logger.error(f"Redis error locking port {port}: {e}")
            return True  # Fail open if Redis errors

    def allocate_port(self) -> int:
        """Allocate one available port (Redis-locked)"""
        return self.allocate_ports(1)[0]

    def allocate_ports(self, count: int) -> list:
        """
        Allocate ``count`` distinct available ports, in random order, with
        Redis locking. On failure the ports reserved so far are released.
        """
        start, end = self._get_port_range()
        try:
            ports = choose_ports(start, end, self._get_used_ports(), count,
                                 self.lock_port, self.release_port)
        except ValueError as e:
            raise Exception(str(e))
        logger.info(f"Allocated ports {ports}")
        return ports

    def release_port(self, port: int):
        """Drop the Redis reservation of a port (the DB rows track it from then on)"""
        if not port:
            return
        redis = self.get_redis_client()
        if not redis:
            return
        try:
            redis.delete(f"port_lock:{port}")
        except Exception as e:
            logger.warning(f"Failed to release port {port}: {e}")

    def release_ports(self, ports):
        for port in set(p for p in (ports or []) if p):
            self.release_port(port)
    
    def get_available_count(self) -> int:
        """Get number of available ports"""
        start, end = self._get_port_range()
        used_ports = self._get_used_ports()
        
        total_ports = end - start + 1
        return total_ports - len(used_ports)
