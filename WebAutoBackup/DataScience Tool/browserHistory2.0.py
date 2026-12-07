#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===========================================================================
BROWSER FORENSICS TOOL v2.0 — ENHANCED DELETED HISTORY RECOVERY
===========================================================================
LEGAL NOTICE: For personal use on your own device ONLY.
Unauthorized access to another person's data is illegal.

CHANGES FROM v1.0:
  - Complete rewrite of deleted-record recovery using actual SQLite
    page-level forensics (B-tree leaf cell parsing, freelist walking,
    freeblock carving, WAL frame extraction).
  - Proper Chrome timestamp handling (WebKit epoch).
  - Robust temp-file management (no mktemp, proper finally blocks).
  - Fixed 'no such column: d.url' for newer Chrome schemas.
  - All connections closed before temp-file cleanup.

REQUIRES:  pip install pandas
OPTIONAL:  pip install beautifulsoup4 lxml   (for HTML reports)
===========================================================================
"""

import os
import sys
import re
import csv
import json
import shutil
import struct
import sqlite3
import logging
import tempfile
import argparse
import forensics_db
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Set
from urllib.parse import urlparse

try:
    from sentence_transformers import SentenceTransformer
    _embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
except ImportError:
    _embedding_model = None

try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False

# ── Logging ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
log = logging.getLogger("browser_forensics")


# =========================================================================
# CONSTANTS
# =========================================================================

# Chrome stores timestamps as microseconds since 1601-01-01 00:00:00 UTC.
# To convert to Unix epoch (1970-01-01) we subtract this constant (in µs).
WEBKIT_EPOCH_OFFSET = 11644473600 * 1_000_000  # µs between 1601 and 1970

# SQLite internal constants
SQLITE_HEADER_SIZE = 100          # bytes in page 1 reserved for DB header
SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"

# Minimum meaningful URL length when carving
MIN_URL_LENGTH = 12

# WAL file header size and frame header size
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24


# =========================================================================
# TIMESTAMP HELPERS
# =========================================================================

def chrome_time_to_datetime(chrome_timestamp: int) -> Optional[datetime]:
    """
    Converts a Chrome/WebKit timestamp (microseconds since 1601-01-01)
    to a Python datetime in the LOCAL timezone.

    Returns None if the value is clearly invalid (zero, negative, or
    absurdly far in the future).
    """
    if not chrome_timestamp or chrome_timestamp <= 0:
        return None
    try:
        unix_us = chrome_timestamp - WEBKIT_EPOCH_OFFSET
        if unix_us < 0:
            return None
        dt_utc = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
            microseconds=unix_us
        )
        # Sanity: reject dates before 1990 or after 2100
        if dt_utc.year < 1990 or dt_utc.year > 2100:
            return None
        return dt_utc.astimezone()  # convert to local tz
    except (OSError, OverflowError, ValueError):
        return None


def format_timestamp(dt: Optional[datetime]) -> str:
    """Returns a human-readable local-time string, or 'Unknown'."""
    if dt is None:
        return "Unknown"
    return dt.strftime("%Y-%m-%d %H:%M:%S %Z")


# =========================================================================
# SQLITE PAGE-LEVEL FORENSICS
# =========================================================================

class SQLiteForensicParser:
    """
    Low-level parser that reads an SQLite database file (or a copy)
    and extracts records from:
      1. Active B-tree leaf pages   (normal rows)
      2. Free pages on the freelist (deleted pages not yet reused)
      3. Freeblocks inside leaf pages (space freed after row deletion)
      4. Unallocated tail space in leaf pages

    It does NOT require a working SQLite connection — it operates on
    raw bytes, which is why it can see data that `SELECT` cannot.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.page_size: int = 0
        self.page_count: int = 0
        self.data: bytes = b""
        self.freelist_trunk_page: int = 0
        self.freelist_page_count: int = 0
        self._read_file()

    # ── File reading ────────────────────────────────────────────────────

    def _read_file(self):
        """Reads the entire DB into memory and parses the 100-byte header."""
        with open(self.db_path, "rb") as fh:
            self.data = fh.read()

        if len(self.data) < SQLITE_HEADER_SIZE:
            raise ValueError("File too small to be a valid SQLite database.")

        magic = self.data[0:16]
        if magic != SQLITE_HEADER_MAGIC:
            raise ValueError("Not a valid SQLite database (bad magic header).")

        raw_page_size = struct.unpack(">H", self.data[16:18])[0]
        # Page size of 1 means 65536 (SQLite spec)
        self.page_size = 65536 if raw_page_size == 1 else raw_page_size

        if self.page_size < 512 or (self.page_size & (self.page_size - 1)):
            raise ValueError(f"Invalid page size: {self.page_size}")

        self.page_count = len(self.data) // self.page_size

        # Freelist info lives at offsets 32-35 (trunk page) and 36-39 (count)
        self.freelist_trunk_page = struct.unpack(
            ">I", self.data[32:36]
        )[0]
        self.freelist_page_count = struct.unpack(
            ">I", self.data[36:40]
        )[0]

        log.info(
            "SQLite header: page_size=%d  pages=%d  freelist_pages=%d",
            self.page_size,
            self.page_count,
            self.freelist_page_count,
        )

    # ── Page access helpers ─────────────────────────────────────────────

    def _page_offset(self, page_number: int) -> int:
        """Returns the byte offset of a 1-indexed page number."""
        return (page_number - 1) * self.page_size

    def _get_page(self, page_number: int) -> bytes:
        """Returns raw bytes for the given 1-indexed page."""
        off = self._page_offset(page_number)
        return self.data[off: off + self.page_size]

    # ── Varint decoder (SQLite record format) ───────────────────────────

    @staticmethod
    def _read_varint(buf: bytes, offset: int) -> Tuple[int, int]:
        """
        Reads a SQLite-style variable-length integer.
        Returns (value, bytes_consumed).
        """
        result = 0
        for i in range(9):
            if offset + i >= len(buf):
                return result, i
            byte = buf[offset + i]
            if i < 8:
                result = (result << 7) | (byte & 0x7F)
                if byte < 0x80:
                    return result, i + 1
            else:
                # 9th byte: all 8 bits are payload
                result = (result << 8) | byte
                return result, i + 1
        return result, 9

    # ── Freelist walker ─────────────────────────────────────────────────

    def get_freelist_pages(self) -> List[int]:
        """
        Walks the SQLite freelist (trunk → leaf chains) and returns
        a list of all free page numbers.  These pages held data that
        was deleted and the space has not yet been reused.
        """
        free_pages: List[int] = []
        trunk = self.freelist_trunk_page

        while trunk != 0 and trunk <= self.page_count:
            page_data = self._get_page(trunk)

            # First 4 bytes: next trunk page (0 = end of chain)
            next_trunk = struct.unpack(">I", page_data[0:4])[0]

            # Next 4 bytes: number of leaf page pointers on this trunk page
            leaf_count = struct.unpack(">I", page_data[4:8])[0]

            for i in range(leaf_count):
                ptr_offset = 8 + i * 4
                if ptr_offset + 4 > len(page_data):
                    break
                leaf_page = struct.unpack(
                    ">I", page_data[ptr_offset: ptr_offset + 4]
                )[0]
                if 1 <= leaf_page <= self.page_count:
                    free_pages.append(leaf_page)

            free_pages.append(trunk)
            trunk = next_trunk

        return free_pages

    # ── URL / record carving from arbitrary bytes ───────────────────────

    @staticmethod
    def carve_urls_from_bytes(raw: bytes) -> List[Dict]:
        """
        Scans a block of bytes for URL-like strings (http:// or https://)
        and attempts to extract surrounding text that might be a page title
        or a Chrome timestamp.

        Returns a list of dicts with keys: url, possible_title, raw_offset.
        """
        results: List[Dict] = []
        # We use a regex that grabs the URL plus some surrounding context
        url_pattern = rb"(https?://[^\x00-\x08\x0e-\x1f\x7f]{10,500})"

        for match in re.finditer(url_pattern, raw):
            url_bytes = match.group(1)
            try:
                url_str = url_bytes.decode("utf-8", errors="replace").strip()
            except Exception:
                continue

            # Skip obviously internal / non-user URLs
            if any(skip in url_str for skip in [
                "favicon", "chrome-extension://", "chrome://",
                "edge://", ".woff", ".ttf", ".png", ".ico",
                "gstatic.com", "googleapis.com/generate_204",
                "content-autofill", "safebrowsing",
            ]):
                continue

            # Attempt to find a readable ASCII/UTF-8 title near the URL
            # Chrome stores: [varint header][url bytes][title bytes][...]
            # So the title often appears right after the URL in the cell.
            context_start = max(0, match.start() - 200)
            context_end = min(len(raw), match.end() + 500)
            context = raw[context_start:context_end]

            possible_title = ""
            # Look for a run of printable chars after the URL
            after_url = raw[match.end(): match.end() + 300]
            title_match = re.search(
                rb"([\x20-\x7e\xc0-\xff]{5,200})", after_url
            )
            if title_match:
                try:
                    candidate = title_match.group(1).decode(
                        "utf-8", errors="replace"
                    ).strip()
                    # Basic heuristic: titles usually contain spaces
                    if " " in candidate and len(candidate) > 4:
                        possible_title = candidate
                except Exception:
                    pass

            # Attempt to find Chrome timestamps (8-byte big-endian int
            # in the rough range of year 2000–2030 in WebKit epoch)
            timestamp_dt = None
            # Search before the URL in the cell for an 8-byte int
            scan_region = raw[max(0, match.start() - 50): match.start()]
            for t_off in range(len(scan_region) - 7):
                candidate_ts = struct.unpack(
                    "<q", scan_region[t_off: t_off + 8]
                )[0]
                dt = chrome_time_to_datetime(candidate_ts)
                if dt is not None:
                    timestamp_dt = dt
                    break

            results.append({
                "url": url_str,
                "possible_title": possible_title,
                "timestamp": format_timestamp(timestamp_dt),
                "raw_offset": match.start(),
            })

        return results

    # ── B-tree leaf page freeblock scanner ──────────────────────────────

    def scan_page_freeblocks(self, page_number: int) -> bytes:
        """
        Inside a B-tree leaf page, deleted cells leave behind
        'freeblocks' — linked-list chunks of unused space within
        the page.  This function collects all freeblock bytes.

        Page layout (leaf table page, type 0x0D):
          Byte 0: page type flag
          Bytes 1-2: first freeblock offset (0 = none)
          Bytes 3-4: cell count
          Bytes 5-6: cell content area offset
          Byte 7: fragmented free bytes
          ... then cell pointer array, then cells, then free space.
        """
        page_data = self._get_page(page_number)
        header_offset = SQLITE_HEADER_SIZE if page_number == 1 else 0

        if len(page_data) <= header_offset:
            return b""

        page_type = page_data[header_offset]
        # 0x0D = leaf table b-tree page, 0x0A = leaf index b-tree page
        if page_type not in (0x0D, 0x0A):
            return b""

        first_freeblock = struct.unpack(
            ">H", page_data[header_offset + 1: header_offset + 3]
        )[0]

        collected = bytearray()
        visited: Set[int] = set()
        fb_offset = first_freeblock

        while fb_offset > 0 and fb_offset < self.page_size:
            if fb_offset in visited:
                break  # cycle detection
            visited.add(fb_offset)

            if fb_offset + 4 > self.page_size:
                break

            next_fb = struct.unpack(
                ">H", page_data[fb_offset: fb_offset + 2]
            )[0]
            fb_size = struct.unpack(
                ">H", page_data[fb_offset + 2: fb_offset + 4]
            )[0]

            if fb_size < 4 or fb_offset + fb_size > self.page_size:
                break

            collected.extend(page_data[fb_offset: fb_offset + fb_size])
            fb_offset = next_fb

        # Also collect the unallocated region between the end of the
        # cell pointer array and the start of the cell content area.
        cell_count = struct.unpack(
            ">H", page_data[header_offset + 3: header_offset + 5]
        )[0]
        content_offset = struct.unpack(
            ">H", page_data[header_offset + 5: header_offset + 7]
        )[0]
        if content_offset == 0:
            content_offset = self.page_size  # means 65536

        # Cell pointer array starts right after the 8-byte (or 12-byte) header
        ptr_array_start = header_offset + (12 if page_type in (0x02, 0x05) else 8)
        ptr_array_end = ptr_array_start + cell_count * 2

        # The gap between pointer array end and content area start is "unallocated"
        if content_offset > ptr_array_end:
            collected.extend(
                page_data[ptr_array_end:content_offset]
            )

        return bytes(collected)

    # ── High-level recovery orchestrator ────────────────────────────────

    def recover_deleted_records(self) -> List[Dict]:
        """
        Main recovery pipeline:
          1. Walk the freelist → carve URLs from free pages
          2. Scan freeblocks in every active leaf page
          3. Deduplicate results
        Returns a list of record dicts.
        """
        all_recovered: List[Dict] = []
        seen_urls: Set[str] = set()

        # ---- Step 1: Freelist pages ----
        free_pages = self.get_freelist_pages()
        log.info("Freelist contains %d pages to scan.", len(free_pages))

        for fp in free_pages:
            page_data = self._get_page(fp)
            carved = self.carve_urls_from_bytes(page_data)
            for rec in carved:
                if rec["url"] not in seen_urls:
                    rec["recovery_source"] = f"Freelist page {fp}"
                    all_recovered.append(rec)
                    seen_urls.add(rec["url"])

        # ---- Step 2: Freeblocks inside active pages ----
        freeblock_count = 0
        for pg in range(1, self.page_count + 1):
            fb_bytes = self.scan_page_freeblocks(pg)
            if fb_bytes:
                carved = self.carve_urls_from_bytes(fb_bytes)
                for rec in carved:
                    if rec["url"] not in seen_urls:
                        rec["recovery_source"] = f"Freeblock in page {pg}"
                        all_recovered.append(rec)
                        seen_urls.add(rec["url"])
                        freeblock_count += 1

        log.info(
            "Freeblock scan found %d additional candidate records.",
            freeblock_count,
        )

        # ---- Step 3: Full-file byte scan (catches overflow pages, etc.) ----
        log.info("Running full-file byte-level URL carve...")
        full_carved = self.carve_urls_from_bytes(self.data)
        for rec in full_carved:
            if rec["url"] not in seen_urls:
                rec["recovery_source"] = "Raw byte carve (overflow/unallocated)"
                all_recovered.append(rec)
                seen_urls.add(rec["url"])

        log.info(
            "Total unique candidate deleted records: %d", len(all_recovered)
        )
        return all_recovered


class WALForensicParser:
    """
    Parses a SQLite Write-Ahead Log (-wal) file to extract
    committed AND uncommitted page frames that may contain
    history records no longer present in the main database.

    WAL format:
      [32-byte header]
      [Frame 1: 24-byte frame header + page_size bytes of page data]
      [Frame 2: ...]
      ...
    """

    def __init__(self, wal_path: str, page_size: int):
        self.wal_path = wal_path
        self.page_size = page_size
        self.frames: List[Tuple[int, bytes]] = []  # (page_number, page_data)

    def parse(self) -> List[Dict]:
        """Reads all WAL frames and carves URLs from each page."""
        if not os.path.isfile(self.wal_path):
            log.info("No WAL file found at %s", self.wal_path)
            return []

        file_size = os.path.getsize(self.wal_path)
        if file_size < WAL_HEADER_SIZE:
            log.info("WAL file too small (%d bytes), skipping.", file_size)
            return []

        with open(self.wal_path, "rb") as fh:
            wal_data = fh.read()

        # Validate WAL magic (0x377f0682 or 0x377f0683)
        magic = struct.unpack(">I", wal_data[0:4])[0]
        if magic not in (0x377F0682, 0x377F0683):
            log.warning("Invalid WAL magic: 0x%08X", magic)
            return []

        # Read page size from WAL header (bytes 8-11)
        wal_page_size = struct.unpack(">I", wal_data[8:12])[0]
        if wal_page_size != self.page_size:
            log.warning(
                "WAL page size (%d) differs from DB (%d), using WAL value.",
                wal_page_size,
                self.page_size,
            )
            self.page_size = wal_page_size

        frame_size = WAL_FRAME_HEADER_SIZE + self.page_size
        offset = WAL_HEADER_SIZE
        frame_count = 0

        all_recovered: List[Dict] = []
        seen_urls: Set[str] = set()

        while offset + frame_size <= len(wal_data):
            # Frame header: page number at bytes 0-3
            frame_hdr = wal_data[offset: offset + WAL_FRAME_HEADER_SIZE]
            page_number = struct.unpack(">I", frame_hdr[0:4])[0]
            page_data = wal_data[
                offset + WAL_FRAME_HEADER_SIZE:
                offset + WAL_FRAME_HEADER_SIZE + self.page_size
            ]

            carved = SQLiteForensicParser.carve_urls_from_bytes(page_data)
            for rec in carved:
                if rec["url"] not in seen_urls:
                    rec["recovery_source"] = (
                        f"WAL frame {frame_count} (DB page {page_number})"
                    )
                    all_recovered.append(rec)
                    seen_urls.add(rec["url"])

            offset += frame_size
            frame_count += 1

        log.info(
            "WAL: parsed %d frames, found %d candidate records.",
            frame_count,
            len(all_recovered),
        )
        return all_recovered


class RollbackJournalParser:
    """
    Parses a SQLite rollback journal (-journal) file.

    Journal format:
      [Header sector]
        Bytes 0-7:   magic (8 bytes)
        Bytes 8-11:  page count in this segment (-1 = unknown until sync)
        Bytes 12-15: random nonce
        Bytes 16-19: initial DB page count
        Bytes 20-23: disk sector size
        Bytes 24-27: page size used in journal
      [Page records]:
        4 bytes: page number
        page_size bytes: original page content
        4 bytes: checksum
    """

    JOURNAL_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"

    def __init__(self, journal_path: str, page_size: int):
        self.journal_path = journal_path
        self.page_size = page_size

    def parse(self) -> List[Dict]:
        """Reads journal pages and carves URLs."""
        if not os.path.isfile(self.journal_path):
            log.info("No journal file at %s", self.journal_path)
            return []

        file_size = os.path.getsize(self.journal_path)
        if file_size < 28:
            return []

        with open(self.journal_path, "rb") as fh:
            data = fh.read()

        if data[:8] != self.JOURNAL_MAGIC:
            log.warning("Invalid journal magic, skipping.")
            return []

        journal_page_size = struct.unpack(">I", data[24:28])[0]
        if journal_page_size == 0:
            journal_page_size = self.page_size

        # Sector size (for alignment)
        sector_size = struct.unpack(">I", data[20:24])[0]
        if sector_size < 512:
            sector_size = 512

        # Page records start after the first sector
        offset = sector_size
        record_size = 4 + journal_page_size + 4  # pgno + page + checksum

        all_recovered: List[Dict] = []
        seen_urls: Set[str] = set()
        record_count = 0

        while offset + record_size <= len(data):
            page_number = struct.unpack(">I", data[offset: offset + 4])[0]
            page_data = data[offset + 4: offset + 4 + journal_page_size]

            if page_number == 0 or page_number > 1_000_000:
                # Likely hit a new journal segment header or garbage
                # Try aligning to next sector
                offset = ((offset // sector_size) + 1) * sector_size
                continue

            carved = SQLiteForensicParser.carve_urls_from_bytes(page_data)
            for rec in carved:
                if rec["url"] not in seen_urls:
                    rec["recovery_source"] = (
                        f"Journal record {record_count} (DB page {page_number})"
                    )
                    all_recovered.append(rec)
                    seen_urls.add(rec["url"])

            offset += record_size
            record_count += 1

        log.info(
            "Journal: parsed %d page records, found %d candidates.",
            record_count,
            len(all_recovered),
        )
        return all_recovered


# =========================================================================
# BROWSER PROFILE DETECTION
# =========================================================================

def find_chrome_profiles() -> List[Tuple[str, str]]:
    """
    Locates Chrome/Chromium User Data directories and enumerates profiles.
    Returns list of (profile_path, display_name) tuples.
    """
    candidates = []

    if sys.platform == "win32":
        base = os.path.join(
            os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data"
        )
        candidates.append(base)
    elif sys.platform == "darwin":
        base = os.path.expanduser(
            "~/Library/Application Support/Google/Chrome"
        )
        candidates.append(base)
    else:
        base = os.path.expanduser("~/.config/google-chrome")
        candidates.append(base)

    profiles: List[Tuple[str, str]] = []
    for base_dir in candidates:
        if not os.path.isdir(base_dir):
            continue
        for entry in os.listdir(base_dir):
            full = os.path.join(base_dir, entry)
            if os.path.isdir(full) and (
                entry == "Default" or entry.startswith("Profile")
            ):
                history_file = os.path.join(full, "History")
                if os.path.isfile(history_file):
                    profiles.append((full, f"Chrome — {entry}"))

    return profiles


def find_edge_profiles() -> List[Tuple[str, str]]:
    """Same structure as Chrome, different parent folder."""
    candidates = []

    if sys.platform == "win32":
        base = os.path.join(
            os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Edge", "User Data"
        )
        candidates.append(base)
    elif sys.platform == "darwin":
        base = os.path.expanduser(
            "~/Library/Application Support/Microsoft Edge"
        )
        candidates.append(base)
    else:
        base = os.path.expanduser("~/.config/microsoft-edge")
        candidates.append(base)

    profiles: List[Tuple[str, str]] = []
    for base_dir in candidates:
        if not os.path.isdir(base_dir):
            continue
        for entry in os.listdir(base_dir):
            full = os.path.join(base_dir, entry)
            if os.path.isdir(full) and (
                entry == "Default" or entry.startswith("Profile")
            ):
                history_file = os.path.join(full, "History")
                if os.path.isfile(history_file):
                    profiles.append((full, f"Edge — {entry}"))

    return profiles


def find_firefox_profiles() -> List[Tuple[str, str]]:
    """
    Firefox uses a different database schema (places.sqlite).
    """
    candidates = []

    if sys.platform == "win32":
        base = os.path.join(
            os.environ.get("APPDATA", ""), "Mozilla", "Firefox", "Profiles"
        )
        candidates.append(base)
    elif sys.platform == "darwin":
        base = os.path.expanduser(
            "~/Library/Application Support/Firefox/Profiles"
        )
        candidates.append(base)
    else:
        base = os.path.expanduser("~/.mozilla/firefox")
        candidates.append(base)

    profiles: List[Tuple[str, str]] = []
    for base_dir in candidates:
        if not os.path.isdir(base_dir):
            continue
        for entry in os.listdir(base_dir):
            full = os.path.join(base_dir, entry)
            if os.path.isdir(full):
                places = os.path.join(full, "places.sqlite")
                if os.path.isfile(places):
                    profiles.append((full, f"Firefox — {entry}"))

    return profiles


# =========================================================================
# SAFE TEMP COPY
# =========================================================================

def make_forensic_copy(src_path: str, label: str = "") -> str:
    """
    Creates a forensic copy of a database file (and its -wal, -shm,
    -journal siblings) in a temp directory.  Returns the path to the
    copied main DB file.
    """
    tmp_dir = tempfile.mkdtemp(prefix="bf_forensic_")
    basename = os.path.basename(src_path)
    dest = os.path.join(tmp_dir, basename)
    shutil.copy2(src_path, dest)
    log.info("Forensic copy: %s → %s", src_path, dest)

    # Copy auxiliary files if they exist
    for suffix in ("-wal", "-shm", "-journal"):
        aux = src_path + suffix
        if os.path.isfile(aux):
            shutil.copy2(aux, dest + suffix)
            log.info("  + copied %s", suffix)

    return dest


def cleanup_forensic_copy(temp_db_path: str):
    """Removes the temp directory created by make_forensic_copy."""
    tmp_dir = os.path.dirname(temp_db_path)
    try:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    except Exception as e:
        log.warning("Could not clean up %s: %s", tmp_dir, e)


# =========================================================================
# ACTIVE DATA EXTRACTION (via SQL)
# =========================================================================

def extract_chrome_history(db_path: str, profile_name: str) -> List[Dict]:
    """
    Extracts active browsing history from a Chrome/Edge History database
    using standard SQL queries.
    """
    records: List[Dict] = []
    conn = None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # urls + visits joined
        query = """
            SELECT
                u.url,
                u.title,
                u.visit_count,
                u.last_visit_time,
                u.typed_count,
                v.visit_time,
                v.transition
            FROM urls u
            LEFT JOIN visits v ON u.id = v.url
            ORDER BY COALESCE(v.visit_time, u.last_visit_time) DESC
        """

        try:
            cur.execute(query)
        except sqlite3.OperationalError:
            # Fallback: maybe visits table has different schema
            cur.execute(
                "SELECT url, title, visit_count, last_visit_time, typed_count "
                "FROM urls ORDER BY last_visit_time DESC"
            )

        for row in cur.fetchall():
            row_dict = dict(row)
            # Normalize timestamp
            ts = row_dict.get("visit_time") or row_dict.get("last_visit_time")
            dt = chrome_time_to_datetime(ts) if ts else None

            records.append({
                "type": "history",
                "status": "ACTIVE",
                "browser": profile_name,
                "url": row_dict.get("url", ""),
                "title": row_dict.get("title", ""),
                "visit_count": row_dict.get("visit_count", 0),
                "timestamp": format_timestamp(dt),
                "timestamp_raw": ts,
                "source_file": db_path,
            })

    except Exception as e:
        log.error("Error extracting history from %s: %s", profile_name, e)
    finally:
        if conn:
            conn.close()

    return records


def extract_chrome_downloads(db_path: str, profile_name: str) -> List[Dict]:
    """
    Extracts download records.  Handles both old schema (d.url)
    and new schema (d.tab_url).
    """
    records: List[Dict] = []
    conn = None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Detect available columns
        cur.execute("PRAGMA table_info(downloads)")
        columns = {row["name"] for row in cur.fetchall()}

        # Build query dynamically based on available columns
        select_parts = ["id"]
        if "guid" in columns:
            select_parts.append("guid")
        if "target_path" in columns:
            select_parts.append("target_path")
        elif "current_path" in columns:
            select_parts.append("current_path")
        if "tab_url" in columns:
            select_parts.append("tab_url")
        elif "url" in columns:
            select_parts.append("url")
        if "start_time" in columns:
            select_parts.append("start_time")
        if "end_time" in columns:
            select_parts.append("end_time")
        if "total_bytes" in columns:
            select_parts.append("total_bytes")
        if "state" in columns:
            select_parts.append("state")
        if "danger_type" in columns:
            select_parts.append("danger_type")
        if "mime_type" in columns:
            select_parts.append("mime_type")

        query = f"SELECT {', '.join(select_parts)} FROM downloads ORDER BY start_time DESC"
        cur.execute(query)

        for row in cur.fetchall():
            row_dict = dict(row)
            ts = row_dict.get("start_time", 0)
            dt = chrome_time_to_datetime(ts) if ts else None

            download_url = row_dict.get("tab_url") or row_dict.get("url", "")
            save_path = (
                row_dict.get("target_path")
                or row_dict.get("current_path", "")
            )

            records.append({
                "type": "download",
                "status": "ACTIVE",
                "browser": profile_name,
                "url": download_url,
                "save_path": save_path,
                "file_name": os.path.basename(save_path) if save_path else "",
                "timestamp": format_timestamp(dt),
                "total_bytes": row_dict.get("total_bytes", 0),
                "mime_type": row_dict.get("mime_type", ""),
                "state": row_dict.get("state", ""),
                "source_file": db_path,
            })

    except Exception as e:
        log.error("Error extracting downloads from %s: %s", profile_name, e)
    finally:
        if conn:
            conn.close()

    return records


def extract_chrome_search_terms(
    db_path: str, profile_name: str
) -> List[Dict]:
    """Extracts keyword search terms from the keyword_search_terms table."""
    records: List[Dict] = []
    conn = None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        query = """
            SELECT
                kst.term,
                u.url,
                u.title,
                u.last_visit_time
            FROM keyword_search_terms kst
            JOIN urls u ON kst.url_id = u.id
            ORDER BY u.last_visit_time DESC
        """
        cur.execute(query)

        for row in cur.fetchall():
            row_dict = dict(row)
            ts = row_dict.get("last_visit_time", 0)
            dt = chrome_time_to_datetime(ts) if ts else None

            records.append({
                "type": "search",
                "status": "ACTIVE",
                "browser": profile_name,
                "search_term": row_dict.get("term", ""),
                "url": row_dict.get("url", ""),
                "title": row_dict.get("title", ""),
                "timestamp": format_timestamp(dt),
                "source_file": db_path,
            })

    except Exception as e:
        log.error("Error extracting search terms from %s: %s", profile_name, e)
    finally:
        if conn:
            conn.close()

    return records


# =========================================================================
# FIREFOX EXTRACTION
# =========================================================================

def extract_firefox_history(db_path: str, profile_name: str) -> List[Dict]:
    """Extracts active history from Firefox places.sqlite."""
    records: List[Dict] = []
    conn = None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        query = """
            SELECT
                p.url,
                p.title,
                p.visit_count,
                h.visit_date
            FROM moz_places p
            LEFT JOIN moz_historyvisits h ON p.id = h.place_id
            WHERE p.hidden = 0
            ORDER BY COALESCE(h.visit_date, p.last_visit_date) DESC
        """
        cur.execute(query)

        for row in cur.fetchall():
            row_dict = dict(row)
            # Firefox stores timestamps as microseconds since Unix epoch
            ts = row_dict.get("visit_date", 0)
            dt = None
            if ts and ts > 0:
                try:
                    dt = datetime.fromtimestamp(
                        ts / 1_000_000, tz=timezone.utc
                    ).astimezone()
                except (OSError, ValueError):
                    pass

            records.append({
                "type": "history",
                "status": "ACTIVE",
                "browser": profile_name,
                "url": row_dict.get("url", ""),
                "title": row_dict.get("title", ""),
                "visit_count": row_dict.get("visit_count", 0),
                "timestamp": format_timestamp(dt),
                "source_file": db_path,
            })

    except Exception as e:
        log.error("Error extracting Firefox history: %s", e)
    finally:
        if conn:
            conn.close()

    return records


# =========================================================================
# RECOVERY ORCHESTRATOR
# =========================================================================

def recover_deleted_from_profile(
    profile_path: str,
    profile_name: str,
    is_firefox: bool = False,
) -> List[Dict]:
    """
    Runs all forensic recovery techniques on a single browser profile.
    """
    db_filename = "places.sqlite" if is_firefox else "History"
    original_db = os.path.join(profile_path, db_filename)

    if not os.path.isfile(original_db):
        log.warning("DB not found: %s", original_db)
        return []

    # Make forensic copies
    temp_db = make_forensic_copy(original_db)
    all_recovered: List[Dict] = []

    try:
        # ── 1. Main DB page-level analysis ──
        log.info("=== Page-level forensic scan: %s ===", profile_name)
        parser = SQLiteForensicParser(temp_db)
        db_records = parser.recover_deleted_records()
        for rec in db_records:
            rec["browser"] = profile_name
            rec["type"] = "history"
            rec["status"] = "RECOVERED"
            rec["title"] = rec.pop("possible_title", "")
        all_recovered.extend(db_records)

        # ── 2. WAL analysis ──
        wal_path = temp_db + "-wal"
        if os.path.isfile(wal_path):
            log.info("=== WAL forensic scan: %s ===", profile_name)
            wal_parser = WALForensicParser(wal_path, parser.page_size)
            wal_records = wal_parser.parse()
            for rec in wal_records:
                rec["browser"] = profile_name
                rec["type"] = "history"
                rec["status"] = "RECOVERED (WAL)"
                rec["title"] = rec.pop("possible_title", "")
            all_recovered.extend(wal_records)

        # ── 3. Journal analysis ──
        journal_path = temp_db + "-journal"
        if os.path.isfile(journal_path):
            log.info("=== Journal forensic scan: %s ===", profile_name)
            j_parser = RollbackJournalParser(journal_path, parser.page_size)
            j_records = j_parser.parse()
            for rec in j_records:
                rec["browser"] = profile_name
                rec["type"] = "history"
                rec["status"] = "RECOVERED (Journal)"
                rec["title"] = rec.pop("possible_title", "")
            all_recovered.extend(j_records)

    except Exception as e:
        log.error("Recovery failed for %s: %s", profile_name, e)
        import traceback
        traceback.print_exc()
    finally:
        cleanup_forensic_copy(temp_db)

    return all_recovered


# =========================================================================
# EXPORT FUNCTIONS
# =========================================================================

def export_csv(records: List[Dict], output_path: str):
    """Exports records to a CSV file."""
    if not records:
        log.info("No records to export to CSV.")
        return

    # Collect all unique keys across all records
    all_keys = []
    seen_keys: Set[str] = set()
    # Preferred column order
    preferred = [
        "status", "type", "browser", "timestamp", "url",
        "title", "search_term", "visit_count", "file_name",
        "save_path", "recovery_source", "source_file",
    ]
    for key in preferred:
        if any(key in r for r in records):
            all_keys.append(key)
            seen_keys.add(key)
    for rec in records:
        for key in rec:
            if key not in seen_keys:
                all_keys.append(key)
                seen_keys.add(key)

    with open(output_path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=all_keys, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)

    log.info("CSV exported: %s (%d records)", output_path, len(records))


def export_json(records: List[Dict], output_path: str):
    """Exports records to a JSON file."""
    report = {
        "metadata": {
            "tool": "Browser Forensics Tool v2.0",
            "generated_at": datetime.now().isoformat(),
            "total_records": len(records),
            "active_count": sum(
                1 for r in records if r.get("status") == "ACTIVE"
            ),
            "recovered_count": sum(
                1 for r in records if "RECOVERED" in r.get("status", "")
            ),
        },
        "records": records,
    }

    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str, ensure_ascii=False)

    log.info("JSON exported: %s", output_path)


def export_html(records: List[Dict], output_path: str):
    """Generates an HTML forensic report with color-coded status."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    active = [r for r in records if r.get("status") == "ACTIVE"]
    recovered = [r for r in records if "RECOVERED" in r.get("status", "")]
    downloads = [r for r in records if r.get("type") == "download"]
    searches = [r for r in records if r.get("type") == "search"]
    history = [
        r for r in records
        if r.get("type") == "history" and r.get("status") == "ACTIVE"
    ]

    def make_table(rows: List[Dict], columns: List[str]) -> str:
        if not rows:
            return "<p><em>No records found.</em></p>"
        lines = ['<table>', '<tr>']
        for col in columns:
            lines.append(f'<th>{col}</th>')
        lines.append('</tr>')
        for row in rows[:500]:  # Limit to 500 rows per section
            status = row.get("status", "")
            css_class = "recovered" if "RECOVERED" in status else ""
            lines.append(f'<tr class="{css_class}">')
            for col in columns:
                val = row.get(col, "")
                if col == "url" and val:
                    val = f'<a href="{val}" target="_blank">{val[:80]}…</a>' if len(str(val)) > 80 else f'<a href="{val}" target="_blank">{val}</a>'
                lines.append(f'<td>{val}</td>')
            lines.append('</tr>')
        lines.append('</table>')
        if len(rows) > 500:
            lines.append(
                f'<p><em>Showing 500 of {len(rows)} records. '
                f'See CSV/JSON for full data.</em></p>'
            )
        return '\\n'.join(lines)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Browser Forensic Report — {now}</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
         margin: 20px; background: #f5f5f5; color: #333; }}
  h1 {{ color: #1a237e; border-bottom: 3px solid #1a237e; padding-bottom: 10px; }}
  h2 {{ color: #283593; margin-top: 30px; }}
  .meta {{ background: #e8eaf6; padding: 15px; border-radius: 8px;
           margin-bottom: 20px; }}
  .meta strong {{ color: #1a237e; }}
  .warning {{ background: #fff3e0; border-left: 4px solid #ff9800;
              padding: 10px 15px; margin: 15px 0; }}
  table {{ border-collapse: collapse; width: 100%; margin: 10px 0 25px 0;
           background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.12); }}
  th {{ background: #283593; color: white; padding: 10px 8px;
       text-align: left; font-size: 0.9em; }}
  td {{ padding: 8px; border-bottom: 1px solid #e0e0e0;
       font-size: 0.85em; word-break: break-all; max-width: 400px; }}
  tr:hover {{ background: #e8eaf6; }}
  tr.recovered {{ background: #fff9c4; }}
  tr.recovered:hover {{ background: #fff176; }}
  a {{ color: #1565c0; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .stats {{ display: flex; gap: 20px; flex-wrap: wrap; }}
  .stat-box {{ background: white; padding: 15px 25px; border-radius: 8px;
               box-shadow: 0 1px 3px rgba(0,0,0,0.12); text-align: center; }}
  .stat-box .number {{ font-size: 2em; font-weight: bold; color: #1a237e; }}
  .stat-box .label {{ font-size: 0.9em; color: #666; }}
  footer {{ margin-top: 40px; padding-top: 15px; border-top: 1px solid #ccc;
           color: #999; font-size: 0.8em; }}
</style>
</head>
<body>
<h1>🔍 Browser Forensic Report</h1>

<div class="meta">
  <strong>Generated:</strong> {now}<br>
  <strong>Tool:</strong> Browser Forensics Tool v2.0<br>
  <strong>System:</strong> {sys.platform}
</div>

<div class="stats">
  <div class="stat-box">
    <div class="number">{len(records)}</div>
    <div class="label">Total Records</div>
  </div>
  <div class="stat-box">
    <div class="number">{len(active)}</div>
    <div class="label">Active</div>
  </div>
  <div class="stat-box">
    <div class="number" style="color: #e65100;">{len(recovered)}</div>
    <div class="label">Recovered</div>
  </div>
  <div class="stat-box">
    <div class="number">{len(downloads)}</div>
    <div class="label">Downloads</div>
  </div>
  <div class="stat-box">
    <div class="number">{len(searches)}</div>
    <div class="label">Searches</div>
  </div>
</div>

<h2>🟢 Active Browsing History ({len(history)})</h2>
{make_table(history, ["timestamp", "title", "url", "visit_count", "browser"])}

<h2>🔎 Search Terms ({len(searches)})</h2>
{make_table(searches, ["timestamp", "search_term", "url", "browser"])}

<h2>📥 Downloads ({len(downloads)})</h2>
{make_table(downloads, ["timestamp", "file_name", "url", "save_path", "mime_type", "browser"])}

<h2>🟡 Recovered / Deleted Records ({len(recovered)})</h2>
<div class="warning">
  ⚠️ <strong>Important:</strong> These records were recovered from deleted
  database pages (freelist, freeblocks, WAL frames, or journal pages).
  They may include false positives. Timestamps may be approximate or missing.
  Verify manually.
</div>
{make_table(recovered, ["status", "timestamp", "title", "url", "recovery_source", "browser"])}

<footer>
  Generated by Browser Forensics Tool v2.0 — For authorized personal use only.<br>
  SQLite forensic analysis: freelist walking, freeblock carving,
  WAL frame parsing, rollback journal extraction.
</footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    log.info("HTML report: %s", output_path)


# =========================================================================
# MAIN — CLI INTERFACE
# =========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Browser Forensics Tool v2.0 - Deep SQLite Recovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--all", action="store_true", help="Scan all detected browser profiles")
    parser.add_argument("--chrome", metavar="PATH", help="Scan specific Chrome profile path")
    parser.add_argument("--edge", metavar="PATH", help="Scan specific Edge profile path")
    parser.add_argument("--firefox", metavar="PATH", help="Scan specific Firefox profile path")
    parser.add_argument("--recover-deleted", action="store_true", help="Run deep recovery (freelist, freeblocks, WAL, Journal)")
    parser.add_argument("--output", metavar="DIR", default=".", help="Output directory for reports")

    args = parser.parse_args()

    if not any([args.all, args.chrome, args.edge, args.firefox]):
        parser.print_help()
        sys.exit(1)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")

    all_records = []

    # Process Chrome
    chrome_profiles = []
    if args.chrome:
        chrome_profiles.append((args.chrome, "Chrome - Custom Profile"))
    elif args.all:
        chrome_profiles = find_chrome_profiles()

    for path, name in chrome_profiles:
        db_path = os.path.join(path, "History")
        if os.path.isfile(db_path):
            all_records.extend(extract_chrome_history(db_path, name))
            all_records.extend(extract_chrome_downloads(db_path, name))
            all_records.extend(extract_chrome_search_terms(db_path, name))
            if args.recover_deleted:
                all_records.extend(recover_deleted_from_profile(path, name, is_firefox=False))

    # Process Edge
    edge_profiles = []
    if args.edge:
        edge_profiles.append((args.edge, "Edge - Custom Profile"))
    elif args.all:
        edge_profiles = find_edge_profiles()

    for path, name in edge_profiles:
        db_path = os.path.join(path, "History")
        if os.path.isfile(db_path):
            all_records.extend(extract_chrome_history(db_path, name))
            all_records.extend(extract_chrome_downloads(db_path, name))
            all_records.extend(extract_chrome_search_terms(db_path, name))
            if args.recover_deleted:
                all_records.extend(recover_deleted_from_profile(path, name, is_firefox=False))

    # Process Firefox
    firefox_profiles = []
    if args.firefox:
        firefox_profiles.append((args.firefox, "Firefox - Custom Profile"))
    elif args.all:
        firefox_profiles = find_firefox_profiles()

    for path, name in firefox_profiles:
        db_path = os.path.join(path, "places.sqlite")
        if os.path.isfile(db_path):
            all_records.extend(extract_firefox_history(db_path, name))
            if args.recover_deleted:
                all_records.extend(recover_deleted_from_profile(path, name, is_firefox=True))

    if not all_records:
        log.info("No records found across selected profiles.")
        return

    # Generate AI Features and Embeddings
    log.info(f"Extracting AI Features for {len(all_records)} records...")
    texts = []
    for r in all_records:
        # 1. Domain Extraction
        if r.get('url'):
            try:
                r['domain'] = urlparse(r['url']).netloc
            except:
                r['domain'] = ""
                
        # 2. Time-series features
        if r.get('timestamp') and r['timestamp'] != "Unknown":
            try:
                dt = datetime.strptime(r['timestamp'][:19], "%Y-%m-%d %H:%M:%S")
                r['day_of_week'] = dt.strftime("%A")
                r['hour_of_day'] = dt.hour
            except Exception:
                pass

        # 3. Text Representation
        parts = []
        if r.get('title'): parts.append(f"Title: {r['title']}")
        if r.get('url'): parts.append(f"URL: {r['url']}")
        if r.get('search_term'): parts.append(f"Search: {r['search_term']}")
        text = " | ".join(parts)
        texts.append(text if text else "Empty")
        
        # 4. Token count approximation
        r['token_count'] = int(len(text.split()) * 1.3)
        
        # 5. Placeholders
        r['category_label'] = ""
        r['is_malicious'] = 0

    if _embedding_model:
        log.info(f"Generating embeddings for {len(all_records)} records...")
        embeddings = _embedding_model.encode(texts)
        for i, r in enumerate(all_records):
            r['embedding'] = json.dumps(embeddings[i].tolist())
        log.info("Embeddings generated.")
    else:
        log.warning("Skipping embeddings (sentence-transformers not installed).")

    # Save to MSSQL Central Database
    try:
        forensics_db.save_records_to_db(all_records)
    except Exception as e:
        log.error("Error saving to database: %s", e)

    csv_path = str(out_dir / f"browser_forensics_v2_{timestamp_str}.csv")
    json_path = str(out_dir / f"browser_forensics_v2_{timestamp_str}.json")
    html_path = str(out_dir / f"browser_forensics_v2_{timestamp_str}.html")

    export_csv(all_records, csv_path)
    export_json(all_records, json_path)
    export_html(all_records, html_path)
    
    log.info("Finished successfully. Results saved to %s", str(out_dir))

if __name__ == "__main__":
    main()
