"""
cache.py

Simple file-based cache for API responses.
Call get() before any API request, set() after any successful response.

Cache is treated as permanent — all data sources (OSV, npm registry, deps.dev)
are either immutable (npm package versions never change once published) or
stable enough for research purposes.

Directory structure:
  data/cache/osv/                    {vuln_id}.json
  data/cache/deps_dev/               {package}__{version}.json
  data/cache/npm_registry/           {package}.json          (full packument)
  data/cache/npm_registry_version/   {package}__{version}.json  (single version)
"""

import json
import os

CACHE_ROOT = os.path.join(os.path.dirname(__file__), "..", "data", "cache")

SOURCES = {
    "osv":                  os.path.join(CACHE_ROOT, "osv"),
    "deps_dev":             os.path.join(CACHE_ROOT, "deps_dev"),
    "npm_registry":         os.path.join(CACHE_ROOT, "npm_registry"),
    "npm_registry_version": os.path.join(CACHE_ROOT, "npm_registry_version"),
}

# Create cache directories on import
for path in SOURCES.values():
    os.makedirs(path, exist_ok=True)


def _cache_path(source, key):
    """Build the file path for a given source and key."""
    safe_key = key.replace("/", "__").replace("@", "AT")
    return os.path.join(SOURCES[source], f"{safe_key}.json")


def get(source, key):
    """
    Return cached data for (source, key), or None if not cached.

    Usage:
        data = cache.get("npm_registry", "minimist")
        if data is None:
            data = fetch_from_api(...)
            cache.set("npm_registry", "minimist", data)
    """
    path = _cache_path(source, key)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def set(source, key, data):
    """
    Save data to cache for (source, key).
    Overwrites any existing entry.
    """
    path = _cache_path(source, key)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


def stats():
    """Print a summary of what's currently cached."""
    print("Cache contents:")
    for source, path in SOURCES.items():
        files = os.listdir(path)
        print(f"  {source}: {len(files)} entries")
