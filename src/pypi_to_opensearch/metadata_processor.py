#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Created on 2025-11-19T17:37:56-05:00

@author: nate
"""
from __future__ import annotations

import email
import io
import os
import sys
import tarfile
import traceback
import zipfile
from dataclasses import asdict, dataclass
from email.parser import Parser
from pathlib import Path
from typing import Iterable

import magic
from bandersnatch.mirror import BandersnatchMirror
from bandersnatch.package import Package
from loguru import logger
from opensearchpy import OpenSearch

# ---------------------------- Logging ----------------------------

logger.remove()
logger.add(sys.stdout, level="INFO")


# ---------------------------- Errors ----------------------------

@dataclass
class FailedMetadataExtract(Exception):
    reason: str
    handled: bool = False

    def to_json(self) -> dict:
        tb = "".join(traceback.format_tb(self.__traceback__)) if self.__traceback__ else ""
        return {
            "traceback": tb,
            "handled": self.handled,
            "reason": self.reason,
        }


# ---------------------------- Helpers ----------------------------

def detect_tarfile_mode(file_path: Path) -> str:
    mime = magic.from_file(str(file_path), mime=True)
    if mime in ("application/gzip", "application/x-gzip"):
        return "r:gz"
    if mime == "application/x-bzip2":
        return "r:bz2"
    if mime in ("application/x-xz", "application/x-lzma"):
        return "r:xz"
    if mime in ("application/x-tar", "application/octet-stream"):
        return "r"
    logger.debug(f"Mime: {mime}")
    raise FailedMetadataExtract("Unrecognized tar mime type.", handled=True)


def validate_metadata_msg(metadata: email.message.Message | None) -> email.message.Message | None:
    if metadata is None:
        logger.debug("Metadata is not a Message.")
        return None

    name = metadata.get("Name")
    version = metadata.get("Version")

    if not version:
        logger.debug("Metadata has no version.")
        return None
    if not name:
        logger.debug("Metadata has no name.")
        return None

    return metadata


def parse_metadata(fp: io.BufferedReader) -> email.message.Message | None:
    text = fp.read().decode("utf-8", errors="replace")
    text = f"{text.strip()}\n\n"
    msg = Parser().parsestr(text)
    return validate_metadata_msg(msg)


def is_metadata_file(name: str) -> bool:
    base = os.path.basename(name)
    if base.startswith("."):
        return False
    if name.endswith("dist-info/METADATA"):
        return True
    if name.endswith("PKG-INFO"):
        return True
    if name.endswith(".egg-info"):
        return True
    return False


def is_tar_file(path: Path) -> bool:
    suffixes = path.suffixes
    if not suffixes:
        return False
    return ".tar" in suffixes or ".tgz" in suffixes


def is_exe_file(path: Path) -> bool:
    return str(path).endswith(".exe")


# ---------------------------- Extraction ----------------------------

def extract_metadata_from_tar(tar_path: Path) -> email.message.Message:
    if tar_path.stat().st_size == 0:
        raise FailedMetadataExtract("File is empty.", handled=True)

    mode = detect_tarfile_mode(tar_path)
    logger.debug("Extracting tar %s with mode %s", tar_path, mode)

    with tarfile.open(tar_path, mode) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            if not is_metadata_file(member.name):
                continue

            logger.debug("Found candidate metadata in %s", member.name)
            fp = tar.extractfile(member)
            if fp is None:
                continue
            if member.size == 0:
                logger.debug("Tar member is empty, continuing...")
                continue

            meta = parse_metadata(fp)
            if meta is None:
                logger.debug("Metadata malformed in %s, skipping...", member.name)
                continue
            return meta

    raise FailedMetadataExtract("Did not find a metadata file.", handled=True)


def extract_metadata_from_zip(zip_path: Path) -> email.message.Message:
    if zip_path.stat().st_size == 0:
        raise FailedMetadataExtract("File is empty.", handled=True)

    data = zip_path.read_bytes()
    zip_start = data.find(b"PK\x03\x04")
    if zip_start == -1:
        raise FailedMetadataExtract("Not a valid zip file.", handled=True)

    zip_data = io.BytesIO(data[zip_start:])
    logger.debug("Extracting zip %s", zip_path)

    with zipfile.ZipFile(zip_data) as zf:
        for name in zf.namelist():
            info = zf.getinfo(name)
            if info.is_dir():
                continue
            if not is_metadata_file(name):
                continue

            logger.debug("Found candidate metadata in %s", name)
            with zf.open(name) as fp:
                if info.file_size == 0:
                    logger.debug("Zip item is empty, continuing...")
                    continue
                meta = parse_metadata(fp)
                if meta is None:
                    logger.debug("Metadata malformed in %s, skipping...", name)
                    continue
                return meta

    raise FailedMetadataExtract("Did not find a metadata file.", handled=True)


def _extract_metadata(pkg_path: Path) -> email.message.Message:
    bname = pkg_path.name

    if bname.startswith("."):
        raise FailedMetadataExtract(
            f"Skipping partially downloaded file: {bname}",
            handled=True,
        )

    if is_tar_file(pkg_path):
        meta = extract_metadata_from_tar(pkg_path)
    elif pkg_path.suffix in (".zip", ".whl", ".egg") or is_exe_file(pkg_path):
        meta = extract_metadata_from_zip(pkg_path)
    elif str(pkg_path).endswith(("rpm", "deb", "msi")):
        raise FailedMetadataExtract("Unhandled package format.", handled=True)
    else:
        raise FailedMetadataExtract("Unhandled format.", handled=True)

    if meta is None:
        logger.debug("Metadata extraction returned None for %s", bname)
        raise FailedMetadataExtract("Returned null metadata.")

    return meta


def extract_metadata(pkg_path: Path) -> email.message.Message | FailedMetadataExtract:
    try:
        return _extract_metadata(pkg_path)
    except FailedMetadataExtract as exc:
        return exc
    except (tarfile.ReadError, EOFError):
        return FailedMetadataExtract("Corrupt tar/zip file.", handled=True)


# ---------------------------- High-level per-file processing ----------------------------

def extract_metadata_for_path(pkg_path: Path) -> tuple[str, email.message.Message | FailedMetadataExtract]:
    basename = pkg_path.name
    result = extract_metadata(pkg_path)
    return basename, result


# ---------------------------- OpenSearch integration ----------------------------

class PackageProcessor:
    def __init__(self) -> None:
        logger.info("Initializing PackageProcessor")

        host = "127.0.0.1"
        port = 9200
        auth = ("admin", "admin")
        self.index_name = "pypi-deps-2"

        self.os_client = OpenSearch(
            hosts=[{"host": host, "port": port}],
            http_auth=auth,
            use_ssl=True,
            verify_certs=False,
            ssl_assert_hostname=False,
            ssl_show_warn=False,
        )

        if not self.os_client.indices.exists(index=self.index_name):
            self.os_client.indices.create(index=self.index_name, body={})

    def process_path(self, metadata, pkg_path: Path) -> bool:
        """
        Process a single file path and index into OpenSearch.

        Returns:
            True if processing is considered successful (bandersnatch should not retry).
            False if this is an "unhandled" failure (caller should raise to trigger retry).
        """
        pkg_basename, metadata_result = extract_metadata_for_path(pkg_path)

        if isinstance(metadata_result, FailedMetadataExtract):
            # Handled failures means "we understand this format is unsupported or corrupt"
            if metadata_result.handled:
                info = {
                    "basename": pkg_basename,
                    "failed": True,
                    "deps": [],
                    "failure_info": metadata_result.to_json(),
                    "meta_str": "",
                }
                self._index_doc(pkg_basename, info)
                return True

            # Unhandled – let caller decide if it wants to retry
            logger.error("Unhandled metadata failure for %s: %s", pkg_basename, metadata_result.reason)
            return False

        # Success path
        assert isinstance(metadata_result, email.message.Message)
        info = {
            "basename": pkg_basename,
            "failed": False,
            "deps": metadata_result.get_all("Requires-Dist") or [],
            "failure_info": {},
            "meta_str": metadata_result.as_string(),
        }
        self._index_doc(pkg_basename, info)
        return True

    def _index_doc(self, doc_id: str, body: dict) -> None:
        self.os_client.index(
            index=self.index_name,
            id=doc_id,
            body=body,
            refresh=True,
        )


# ---------------------------- bandersnatch hook ----------------------------

processor = PackageProcessor()


async def process_downloaded_package(
    package: Package,
    mirror: BandersnatchMirror,
) -> None:
    """
    Called by the custom ProcessingMirror.

    - For "handled" failures (unsupported formats, known bad archives),
      we log + index failure docs and DO NOT raise.
    - For "unhandled" failures (our own bugs, unexpected states),
      we raise to make bandersnatch retry the package next run.
    """
    rel_paths: Iterable[str] = mirror.altered_packages.get(package.name, set())
    file_paths = [mirror.homedir / rel_path for rel_path in rel_paths]
    for path in file_paths:
        if not path.exists():
            raise RuntimeError(f"Expected file missing: {path}")

        logger.info(f"Processing {path.name} ...")
        ok = processor.process_path(package.metadata, path)

        if not ok:
            # Unhandled failure – raise so bandersnatch does NOT mark
            # this package finished and will retry on next sync.
            raise FailedMetadataExtract(
                f"Unhandled metadata failure for {path.name}",
                handled=False,
            )
