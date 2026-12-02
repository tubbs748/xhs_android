"""edith read-surface package: query builders + signed client for the verified
anonymous endpoint set (search family, preload, imagefeed, user info/posted,
hot_list); use python -m algorithm for the CLI."""

from .client import EdithClient
from .params import (
    GEO_PLAIN,
    HOST,
    PATH_COMMENT_LIST,
    PATH_HOT_LIST,
    PATH_IMAGEFEED,
    PATH_PRELOAD,
    PATH_QUERYREC_NOTE,
    PATH_RECOMMEND_INFO,
    PATH_SEARCH_FILTER,
    PATH_SEARCH_NOTES,
    PATH_SEARCH_RECOMMEND,
    PATH_SEARCH_USER,
    PATH_SEARCH_VIDEOS,
    PATH_USER_INFO,
    PATH_USER_POSTED,
    harvest_search,
    known_signal,
)

__all__ = [
    "EdithClient",
    "HOST",
    "GEO_PLAIN",
    "known_signal",
    "harvest_search",
    "PATH_SEARCH_NOTES",
    "PATH_SEARCH_VIDEOS",
    "PATH_SEARCH_USER",
    "PATH_SEARCH_FILTER",
    "PATH_SEARCH_RECOMMEND",
    "PATH_RECOMMEND_INFO",
    "PATH_QUERYREC_NOTE",
    "PATH_HOT_LIST",
    "PATH_PRELOAD",
    "PATH_COMMENT_LIST",
    "PATH_IMAGEFEED",
    "PATH_USER_INFO",
    "PATH_USER_POSTED",
]
