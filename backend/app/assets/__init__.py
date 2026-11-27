"""资产管理：资产库与自动发现。"""
from app.assets.discovery import AssetDiscovery
from app.assets.store import AssetStore

__all__ = ["AssetDiscovery", "AssetStore"]