#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Created on 2025-11-19T17:38:16-05:00

@author: nate
"""
from __future__ import annotations

import asyncio
import sys
from configparser import ConfigParser
from pathlib import Path
from typing import Awaitable, Callable

from bandersnatch.configuration import validate_config_values
from bandersnatch.errors import PackageNotFound
from bandersnatch.master import Master
from bandersnatch.mirror import BandersnatchMirror
from bandersnatch.mirror import mirror as bs_mirror_module
from bandersnatch.package import Package
from bandersnatch.storage import storage_backend_plugins
from loguru import logger

Processor = Callable[[Package, BandersnatchMirror], Awaitable[None]]

logger.remove()
logger.add(sys.stdout, level="INFO")

class ProcessingMirror(BandersnatchMirror):
    def __init__(
        self,
        homedir: Path,
        master: Master,
        processor: Processor,
        **kwargs,
    ) -> None:
        self._processor = processor
        super().__init__(homedir, master, **kwargs)

    def mark_package_for_resync(self, package: Package) -> None:
        """
        Put a finished package back into packages_to_sync and the todo file,
        so the next run will try it again.
        """
        with self._finish_lock:
            # Use the package's serial; if you don't care, you can also
            # use self.target_serial or 0.
            self.packages_to_sync[package.name] = package.serial

            with self.storage_backend.update_safe(
                self.todolist, mode="w+", encoding="utf-8"
            ) as f:
                f.write(f"{self.target_serial}\n")
                todo_lines = [
                    f"{name} {serial}"
                    for name, serial in self.packages_to_sync.items()
                ]
                f.write("\n".join(todo_lines))



    async def package_syncer(self, idx: int) -> None:
        logger.debug(f"Package syncer {idx} started for duty")
        while True:
            try:
                package = self.package_queue.get_nowait()
                await package.update_metadata(self.master, attempts=3)
                await self.process_package(package)
            except asyncio.QueueEmpty:
                logger.debug(f"Package syncer {idx} emptied queue")
                break
            except PackageNotFound:
                continue
            except Exception as e:
                # This does system.exit()
                #self.on_error(e, package=package)
                logger.critical("Marking for resync...")
                self.mark_package_for_resync(package)
                # TODO: Exit if in debug mode?
                continue

    async def process_package(self, package: Package) -> None:
        loop = asyncio.get_running_loop()

        # ---- BEGIN: copy of upstream BandersnatchMirror.process_package ----
        if not package.filter_metadata(self.filters.filter_metadata_plugins()):
            return

        if self.json_save:
            json_saved = await loop.run_in_executor(
                self.storage_backend.executor,
                self.save_json_metadata,
                package.metadata,
                package.name,
            )
            assert json_saved

        package.filter_all_releases_files(self.filters.filter_release_file_plugins())
        package.filter_all_releases(self.filters.filter_release_plugins())

        if self.release_files_save:
            await self.sync_release_files(package)

        await loop.run_in_executor(
            self.storage_backend.executor,
            self.sync_simple_pages,
            package,
        )
        # ---- END: upstream copy ----

        # ---- YOUR PROCESSING STEP HERE ----

        # Important: let exceptions propagate. Do NOT swallow them silently.
        result = self._processor(package, self)
        if asyncio.iscoroutine(result):
            await result

        # If we got here, downloads + processing succeeded → mark finished
        await loop.run_in_executor(
            self.storage_backend.executor,
            self.record_finished_package,
            package.raw_name,
        )

        # Optional cleanup
        await self.cleanup_non_pep_503_paths(package)
