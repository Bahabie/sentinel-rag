"""ACL-scoped RediSearch semantic cache and live OpenFGA ∩ FORCE RLS scope derivation."""

from backend.app.cache.acl_scope import (
    DEFAULT_MAX_CACHEABLE_ACL_DOCS,
    OPENFGA_LIST_OBJECTS_SAFE_CEILING,
    AccessibleDocumentLister,
    AclScopeResolver,
    AclScopeSnapshot,
)
from backend.app.cache.semantic_cache import (
    SemanticCacheHit,
    SemanticCachePartitionKey,
    SemanticCacheService,
    build_cache_partition_key,
)

__all__ = [
    "DEFAULT_MAX_CACHEABLE_ACL_DOCS",
    "OPENFGA_LIST_OBJECTS_SAFE_CEILING",
    "AccessibleDocumentLister",
    "AclScopeResolver",
    "AclScopeSnapshot",
    "SemanticCacheHit",
    "SemanticCachePartitionKey",
    "SemanticCacheService",
    "build_cache_partition_key",
]
