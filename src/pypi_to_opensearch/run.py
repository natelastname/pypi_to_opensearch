#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Created on 2025-11-19T17:38:45-05:00

@author: nate
"""

from __future__ import annotations

import argparse
import asyncio
from configparser import ConfigParser
from pathlib import Path
from typing import Any, List, Optional

from bandersnatch.configuration import BandersnatchConfig, validate_config_values
from bandersnatch.master import Master
from bandersnatch.mirror import BandersnatchMirror, Mirror
from bandersnatch.mirror import mirror as bs_mirror
from bandersnatch.storage import storage_backend_plugins
from pypi_to_opensearch.metadata_processor import process_downloaded_package
from pypi_to_opensearch.mirror import ProcessingMirror


async def mirror_with_processing(
    config_path: str,
    specific_packages: Optional[List[str]] = None,
    sync_simple_index: bool = True,
) -> int:
    config = BandersnatchConfig(Path(config_path))
    config_values = validate_config_values(config)

    storage_plugin = next(
        iter(
            storage_backend_plugins(
                config_values.storage_backend_name,
                config=config,
                clear_cache=True,
            )
        )
    )

    mirror_url = config.get("mirror", "master")
    allow_non_https = config.getboolean("mirror", "allow-non-https")
    timeout = config.getfloat("mirror", "timeout")
    global_timeout = config.getfloat("mirror", "global-timeout", fallback=None)
    proxy = config.get("mirror", "proxy", fallback=None)
    storage_backend = config_values.storage_backend_name
    homedir = Path(config.get("mirror", "directory"))

    async with Master(
        mirror_url,
        timeout,
        global_timeout,
        proxy,
        allow_non_https,
        config_values.api_method,
    ) as master:
        mirror = ProcessingMirror(
            homedir,
            master,
            processor=process_downloaded_package,
            storage_backend=storage_backend,
            stop_on_error=config.getboolean("mirror", "stop-on-error"),
            workers=config.getint("mirror", "workers"),
            hash_index=config.getboolean("mirror", "hash-index"),
            json_save=config_values.json_save,
            root_uri=config_values.root_uri,
            digest_name=config_values.digest_name,
            compare_method=config_values.compare_method,
            keep_index_versions=config.getint("mirror", "keep_index_versions", fallback=0),
            diff_append_epoch=config_values.diff_append_epoch,
            diff_full_path=None,
            cleanup=config_values.cleanup,
            release_files_save=config_values.release_files_save,
            download_mirror=config_values.download_mirror,
            download_mirror_no_fallback=config_values.download_mirror_no_fallback,
            simple_format=config_values.simple_format,
        )
        # Create the directory structure
        mirror._bootstrap()
        await mirror.synchronize(
            specific_packages,
            sync_simple_index=sync_simple_index,
        )

    return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--config", default="/etc/bandersnatch.conf")
    args = parser.parse_args()

    asyncio.run(mirror_with_processing(args.config))
