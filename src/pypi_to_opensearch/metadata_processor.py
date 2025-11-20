#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Created on 2025-11-19T17:37:56-05:00

@author: nate
"""
from __future__ import annotations

import codecs
import email
import io
import json
import os
import sys
import tarfile
import traceback
import zipfile
from collections import defaultdict
from email.parser import HeaderParser, Parser
from io import StringIO
from pathlib import Path
from typing import Iterable

import dask
import magic
from bandersnatch.mirror import BandersnatchMirror
from bandersnatch.package import Package
from loguru import logger
from opensearchpy import OpenSearch

# ---------------------------- Processing ----------------------------

logger.remove()
logger.add(sys.stdout, level="INFO")


class FailedMetadataExtract(Exception):
    def __init__(self, reason, handled=False):
        self.reason = reason
        self.handled = handled
    def to_json(self):
        tb = "".join(traceback.format_tb(self.__traceback__))
        return {
            "traceback": tb,
            "handled": self.handled,
            "reason": self.reason
        }


def detect_tarfile_mode(file_path):
    """
    Uses libmagic to detect tarfile compression and return the tarfile mode.
    Requires `python-magic`.
    """
    mime = magic.from_file(file_path, mime=True)
    if mime in ('application/gzip', 'application/x-gzip'):
        return 'r:gz'
    elif mime == 'application/x-bzip2':
        return 'r:bz2'
    elif mime in ('application/x-xz', 'application/x-lzma'):
        return 'r:xz'
    elif mime in ('application/x-tar', 'application/octet-stream'):
        return 'r'
    else:
        logger.debug(f"Mime: {mime}")
        raise FailedMetadataExtract(
            f"Unrecognized tar mime type.",
            handled=True
        )

def validate_metadata_msg(metadata: email.message.Message):
    if not metadata:
        logger.debug("Metadata is not a Message.")
        return
    name = metadata.get("Name", None)
    version = metadata.get("Version", None)
    if not version:
        logger.debug("Metadata has no version.")
        return
    if not name:
        logger.debug("Metadata has no name.")
        return
    return metadata

def parse_metadata(fp):
    # TextIOWrapper: When you have a binary stream and want to treat
    # it as a text stream.
    #
    # StringIO: When you have a string and want to read it as a text
    # stream.

    text = fp.read().decode("utf-8", errors="replace")
    text = f"{text.strip()}\n\n"
    text_stream = StringIO(text)
    msg = Parser().parse(text_stream)
    if not msg:
        breakpoint()
    msg = validate_metadata_msg(msg)
    if not msg:
        return None
    return msg

def get_file_size(fp):
    current_pos = fp.tell()
    fp.seek(0, 2)
    size = fp.tell()
    fp.seek(current_pos, 0)
    return size

def is_metadata_file(name):
    if os.path.basename(name).startswith('.'):
        return False
    if name.endswith("dist-info/METADATA"):
        logger.debug("Has dist-info/METADATA...")
        return True
    elif name.endswith("PKG-INFO"):
        logger.debug("Has PKG-INFO...")
        return True
    elif name.endswith(".egg-info"):
        logger.debug("Has .egg-info...")
        return True
    return False

def extract_metadata_from_tar(tar_path):
    logger.debug("Extracting tar...")

    with open(tar_path, 'rb') as fp:
        size = get_file_size(fp)
        if size == 0:
            raise FailedMetadataExtract("File is empty.", handled=True)

    open_mode = detect_tarfile_mode(tar_path)

    with tarfile.open(tar_path, open_mode) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            logger.debug(f"{member.name}")
            if not is_metadata_file(member.name):
                continue
            with tar.extractfile(member) as fp:
                size = get_file_size(fp)
                if size == 0:
                    logger.debug("Item is empty, continuing...")
                    continue
                meta = parse_metadata(fp)
                if meta == None:
                    # Most packages that end up here are project
                    # templates that contain empty scaffold files
                    logger.debug("Metadata is malformed, skipping...")
                    continue
                return meta

    raise FailedMetadataExtract(
        "Did not find a metadata file.",
        handled=True
    )
    return None


def extract_metadata_from_zip(zip_path):
    logger.debug("Extracting zip...")

    with open(zip_path, 'rb') as fp:
        size = get_file_size(fp)
        if size == 0:
            raise FailedMetadataExtract("File is empty.", handled=True)

    with open(zip_path, "rb") as fp:
        data = fp.read()
    zip_start = data.find(b"PK\x03\x04")
    if zip_start == -1:
        logger.warning("Not a valid zip file")
        raise FailedMetadataExtract("Not a valid zip file.")

    zip_data = io.BytesIO(data[zip_start:])

    with zipfile.ZipFile(zip_data) as zipf:
        for name in zipf.namelist():
            # wheels have METADATA inside *.dist-info/
            info = zipf.getinfo(name)
            if info.is_dir():
                continue

            logger.debug(f"{name}")

            if not is_metadata_file(name):
                continue

            with zipf.open(name) as fp:
                size = get_file_size(fp)
                if size == 0:
                    logger.debug("Zip item is empty, continuing...")
                    continue
                meta = parse_metadata(fp)
                if meta == None:
                    continue
                return meta

    raise FailedMetadataExtract(
        "Did not find a metadata file.",
        handled=True
    )
    return None


def is_tar_file(filename: str) -> bool:
    path = Path(filename)
    suffixes = path.suffixes
    if not suffixes:
        return False
    # Check if .tar is in the suffixes (e.g., ['.tar', '.gz'])
    tar1 = ".tar" in suffixes
    tar2 = '.tgz' in suffixes
    return tar1 or tar2

def is_exe_file(filename:str) -> bool:
    return filename.endswith('.exe')


def _extract_metadata(pkg_path):
    metadata = None
    bname = os.path.basename(str(pkg_path))
    if bname.startswith('.'):
        raise FailedMetadataExtract(
            f"Skipping partially downloaded: {bname}",
            handled=True
        )
    elif is_tar_file(str(pkg_path)):
        metadata = extract_metadata_from_tar(pkg_path)
    elif pkg_path.suffix in ['.zip', '.whl', '.egg']:
        metadata = extract_metadata_from_zip(pkg_path)
    elif is_exe_file(str(pkg_path)):
        metadata = extract_metadata_from_zip(pkg_path)
    elif str(pkg_path).endswith('rpm'):
        # Unhandled
        metadata = None
        raise FailedMetadataExtract(
            "Unhandled RPM file.",
            handled=True
        )
    elif str(pkg_path).endswith('deb'):
        # Unhandled
        metadata = None
        raise FailedMetadataExtract(
            "Unhandled DEB file.",
            handled=True
        )
    elif str(pkg_path).endswith('msi'):
        # Unhandled
        metadata = None
        raise FailedMetadataExtract(
            "Unhandled MSI file.",
            handled=True
        )
    else:
        # This is a very small % of packages
        raise FailedMetadataExtract(
            "Unhandled format.",
            handled=True
        )

    if not metadata:
        logger.debug(bname)
        raise FailedMetadataExtract("Returned null metadata.")

    return metadata


def extract_metadata(pkg_path):
    try:
        metadata = _extract_metadata(pkg_path)
        #metadata = validate_metadata(metadata)
        return metadata
    except FailedMetadataExtract as exc:
        return exc
    except tarfile.ReadError as exc:
        return FailedMetadataExtract(
            "Corrupt tar file. (tarfile.ReadError)",
            handled=True
        )
    except EOFError:
        return FailedMetadataExtract(
            "Corrupt tar file. (EOFError)",
            handled=True
        )

def process_package(pkg_path: str):
    basename = os.path.basename(str(pkg_path))
    metadata = extract_metadata(pkg_path)
    if isinstance(metadata, FailedMetadataExtract):
        bname = os.path.basename(pkg_path)
        logger.warning(f"could not retrieve metadata for: {bname}")
        if metadata.handled:
            return basename, metadata
        print("#############################################")
        print("# Unhandled failure, rerunning in debug mode:")
        print("#############################################")
        logger.remove()
        logger.add(sys.stdout, level="DEBUG")
        metadata = extract_metadata(pkg_path)
        print("#############################################")
        print(metadata.to_json()['traceback'])
        print("#############################################")
        logger.remove()
        logger.add(sys.stdout, level="INFO")
        breakpoint()
        pass
        #continue
    elif isinstance(metadata, email.message.Message):
        return basename, metadata
    else:
        breakpoint()

    return None

class PackageProcessor:
    def __init__(self):
        logger.info(__name__)
        ##################################################################
        host = '127.0.0.1'
        port = 9200
        auth = ('admin', 'admin')
        self.index_name = 'pypi-deps-2'
        ##################################################################

        ##################################################################
        self.os_client = OpenSearch(
            hosts=[{'host': host, 'port': port}],
            http_auth=auth,
            use_ssl=True,
            verify_certs=False,
            ssl_assert_hostname=False,
            ssl_show_warn=False
        )
        if not self.os_client.indices.exists(index=self.index_name):
            response = self.os_client.indices.create(
                index=self.index_name,
                body={}
            )

    def process_package(self, pkg_path):
        ##################################################################
        # problematic packages:
        # - camsaxs-1.0.3-py3.9.egg
        # - all rpms
        package_paths = {}
        failed = None
        info = {}

        try:
            pkg_basename, metadata = process_package(pkg_path)
        except Exception as exc:
            #traceback.print_exc()
            logger.exception(exc)


        if isinstance(metadata, FailedMetadataExtract):
            exc_info = metadata.to_json()
            failed = False
            info = {
                "basename": pkg_basename,
                "failed": True,
                "deps": [],
                "failure_info": exc_info,
                "meta_str": ""
            }
        else:
            assert isinstance(metadata, email.message.Message)
            info = {
                "basename": pkg_basename,
                "failed": False,
                "deps": metadata.get_all("Requires-Dist") or [],
                "failure_info": {},
                "meta_str": metadata.as_string()
            }

        ##############################################################
        # OpenSearch ingest
        ##############################################################
        doc_exists = self.os_client.exists(index=self.index_name, id=pkg_basename)
        if doc_exists:
            pass

        resp = self.os_client.index(
            index=self.index_name,
            body=info,
            id=pkg_basename,
            refresh=True
        )





# ---------------------------- entrypoint ----------------------------

processor = PackageProcessor()

async def process_downloaded_package(
    package: Package,
    mirror: BandersnatchMirror,
) -> None:
    """
    Example: run some processing on newly-downloaded files for this package.

    Raise an exception if processing fails; bandersnatch will then retry.
    """
    # Files that changed/downloaded this run:
    rel_paths: Iterable[str] = mirror.altered_packages.get(package.name, set())
    file_paths = [mirror.homedir / rel_path for rel_path in rel_paths]

    # You can also just walk mirror.webdir / "packages" if you prefer.

    for path in file_paths:
        # Do your real work here (extract, index, scan, etc.)
        # If anything goes wrong, just raise.
        if not path.exists():
            raise RuntimeError(f"Expected file missing: {path}")

        # placeholder: e.g. call out to another tool

        basename = os.path.basename(path)
        logger.info(f"'{basename}'...")
        processor.process_package(path)

    # If we get here, processing is considered successful.
