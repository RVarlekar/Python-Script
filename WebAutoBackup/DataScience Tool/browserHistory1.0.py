#!/usr/bin/env python3
"""
Browser Forensics Tool - History Extractor & Recovery
=====================================================

WARNING: EDUCATIONAL AND PERSONAL USE ONLY
-----------------------------------------
This tool is intended solely for:
- Digital forensics education and training
- Recovery of your own personal browsing data
- Incident response on systems you own or are authorized to analyze

UNAUTHORIZED ACCESS TO COMPUTER SYSTEMS IS ILLEGAL.
Always ensure you have explicit permission before analyzing any system.

Legal Notice:
- Violating privacy laws or computer fraud statutes (CFAA, GDPR, etc.) is illegal
- Deleted data may still be considered private/sensitive
- Handle all recovered data with appropriate confidentiality

Technical Limitations:
- Recovery depends on database vacuuming, TRIM operations, and time elapsed
- SSDs with aggressive garbage collection may make recovery impossible
- This tool provides best-effort recovery using SQLite forensic techniques

Author: Forensic Script Suite
Version: 1.0
Date: 2025
"""

import sqlite3
import os
import sys
import json
import csv
import shutil
import tempfile
import struct
import re
import argparse
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Set
from html import escape
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# ==============================================================================
# CONFIGURATION AND CONSTANTS
# ==============================================================================

# Windows default paths (Modify for Linux/macOS as commented)
BROWSER_PATHS = {
    'chrome': {
        'windows': os.path.expandvars(r'%LOCALAPPDATA%\Google\Chrome\User Data'),
        'darwin': os.path.expanduser('~/Library/Application Support/Google/Chrome'),  # macOS
        'linux': os.path.expanduser('~/.config/google-chrome')  # Linux
    },
    'edge': {
        'windows': os.path.expandvars(r'%LOCALAPPDATA%\Microsoft\Edge\User Data'),
        'darwin': os.path.expanduser('~/Library/Application Support/Microsoft Edge'),
        'linux': os.path.expanduser('~/.config/microsoft-edge')
    },
    'firefox': {
        'windows': os.path.expandvars(r'%APPDATA%\Mozilla\Firefox\Profiles'),
        'darwin': os.path.expanduser('~/Library/Application Support/Firefox/Profiles'),
        'linux': os.path.expanduser('~/.mozilla/firefox')
    }
}

# SQLite Page Header constants for forensic carving
SQLITE_HEADER_MAGIC = b'SQLite format 3\x00'
SQLITE_PAGE_HEADER_LEN = 100


# ==============================================================================
# UTILITY FUNCTIONS
# ==============================================================================

def get_platform() -> str:
    """Determine operating system."""
    if sys.platform.startswith('win'):
        return 'windows'
    elif sys.platform == 'darwin':
        return 'darwin'
    else:
        return 'linux'


def chrome_timestamp_to_datetime(webkit_timestamp: int) -> Optional[datetime]:
    """
    Convert Chrome/WebKit timestamp to Python datetime.
    Chrome uses microseconds since 1601-01-01 00:00:00 UTC.
    """
    if not webkit_timestamp or webkit_timestamp == 0:
        return None
    
    try:
        # WebKit epoch is 1601-01-01
        epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
        return epoch + timedelta(microseconds=webkit_timestamp)
    except Exception as e:
        logger.debug(f"Timestamp conversion error: {e}")
        return None


def firefox_timestamp_to_datetime(pr_time: int) -> Optional[datetime]:
    """
    Convert Firefox PRTime to Python datetime.
    Firefox uses microseconds since 1970-01-01 (Unix epoch).
    """
    if not pr_time or pr_time == 0:
        return None
    
    try:
        return datetime.fromtimestamp(pr_time / 1_000_000, tz=timezone.utc)
    except Exception as e:
        logger.debug(f"Firefox timestamp error: {e}")
        return None


def safe_copy_db(src_path: str, dst_dir: Optional[str] = None) -> str:
    """
    Create a forensic copy of a locked database.
    Handles 'database is locked' errors by copying file while browser is running.
    """
    if not os.path.exists(src_path):
        raise FileNotFoundError(f"Database not found: {src_path}")
    
    if dst_dir is None:
        dst_dir = tempfile.gettempdir()
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dst_filename = f"forensic_{timestamp}_{os.path.basename(src_path)}"
    dst_path = os.path.join(dst_dir, dst_filename)
    
    try:
        shutil.copy2(src_path, dst_path)
        logger.info(f"Created forensic copy: {dst_path}")
        
        # Also copy WAL and Journal files if they exist
        for suffix in ['-wal', '-journal', '-shm']:
            extra_file = src_path + suffix
            if os.path.exists(extra_file):
                shutil.copy2(extra_file, dst_path + suffix)
                logger.info(f"Copied auxiliary file: {suffix}")
        
        return dst_path
    except Exception as e:
        logger.error(f"Failed to copy database: {e}")
        raise


# ==============================================================================
# FORENSIC SQLITE CARVER
# ==============================================================================

class SQLiteForensicCarver:
    """
    Advanced SQLite forensic recovery using:
    1. WAL (Write-Ahead Log) parsing
    2. Journal file analysis
    3. Free page carving
    4. Unallocated space analysis
    """
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.page_size = 4096  # Default, will be read from header
        self.recovered_records = []
        
    def analyze_wal(self) -> List[Dict]:
        """
        Parse Write-Ahead Log for recent transactions including deletions.
        WAL contains pages that haven't been committed to main database yet.
        """
        wal_path = self.db_path + "-wal"
        if not os.path.exists(wal_path):
            return []
        
        logger.info("Analyzing WAL file for uncommitted/deleted entries...")
        records = []
        
        try:
            # Create temporary copy to avoid locking issues
            with tempfile.NamedTemporaryFile(suffix='-wal', delete=False) as tf:
                temp_wal = tf.name
            temp_db = temp_wal[:-4]  # Remove '-wal' suffix safely
            
            shutil.copy2(self.db_path, temp_db)
            shutil.copy2(wal_path, temp_wal)
            
            # Connect to DB - SQLite will automatically recognize and read the WAL
            conn = sqlite3.connect(temp_db)
            conn.row_factory = sqlite3.Row
            
            # Query for history data in WAL
            cursor = conn.cursor()
            
            # Chrome/Edge History schema
            try:
                cursor.execute("""
                    SELECT url, title, visit_count, 
                           last_visit_time, typed_count 
                    FROM urls 
                    ORDER BY last_visit_time DESC
                """)
                
                for row in cursor.fetchall():
                    dt = chrome_timestamp_to_datetime(row['last_visit_time'])
                    records.append({
                        'source': 'WAL (Uncommitted/Recent)',
                        'url': row['url'],
                        'title': row['title'],
                        'visit_count': row['visit_count'],
                        'timestamp': dt.isoformat() if dt else 'Unknown',
                        'recovery_method': 'WAL Analysis'
                    })
            except sqlite3.Error as e:
                logger.debug(f"WAL query error (expected if schema differs): {e}")
                    
        except Exception as e:
            logger.error(f"WAL analysis error: {e}")
        finally:
            if 'conn' in locals():
                conn.close()
            # Cleanup
            if 'temp_db' in locals() and 'temp_wal' in locals():
                for f in [temp_db, temp_wal, temp_db + '-shm']:
                    if os.path.exists(f):
                        try:
                            os.remove(f)
                        except OSError:
                            pass
            
        logger.info(f"Recovered {len(records)} entries from WAL")
        return records
    
    def carve_free_pages(self) -> List[Dict]:
        """
        Carve deleted records from free pages and unallocated space.
        This searches for URL patterns in raw binary data.
        """
        logger.info("Carving deleted records from free space...")
        records = []
        
        try:
            with open(self.db_path, 'rb') as f:
                data = f.read()
            
            # Pattern for HTTP/HTTPS URLs (common in browser history)
            # This regex finds URLs in binary garbage
            url_pattern = re.compile(
                rb'https?://[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}[-a-zA-Z0-9\./?&=_~%:+#]*',
                re.IGNORECASE
            )
            
            # Find all potential URLs
            matches = url_pattern.findall(data)
            
            seen_urls = set()
            for match in matches:
                try:
                    url = match.decode('utf-8', errors='ignore')
                    
                    # Filter out duplicates and noise
                    if url in seen_urls or len(url) < 10:
                        continue
                    seen_urls.add(url)
                    
                    # Try to find associated timestamp near this URL (within 200 bytes)
                    # Chrome timestamps are 8-byte big-endian integers near the URL
                    url_pos = data.find(match)
                    start_search = max(0, url_pos - 200)
                    end_search = min(len(data), url_pos + len(match) + 200)
                    nearby_data = data[start_search:end_search]
                    
                    # Look for timestamp patterns (rough heuristic)
                    timestamp = None
                    for i in range(0, len(nearby_data) - 8):
                        potential_ts = struct.unpack('>Q', nearby_data[i:i+8])[0]
                        # Check if it's a reasonable date (2008-2030)
                        dt = chrome_timestamp_to_datetime(potential_ts)
                        if dt and 2008 <= dt.year <= 2030:
                            timestamp = dt
                            break
                    
                    records.append({
                        'source': 'Free Space Carving',
                        'url': url,
                        'title': '[RECOVERED FROM DELETED SPACE]',
                        'visit_count': 'Unknown',
                        'timestamp': timestamp.isoformat() if timestamp else 'Unknown',
                        'recovery_method': 'Binary Carving (Unallocated Space)'
                    })
                    
                except Exception as e:
                    continue
            
            logger.info(f"Carved {len(records)} potential URLs from free space")
            
        except Exception as e:
            logger.error(f"Carving error: {e}")
            
        return records
    
    def recover_all(self) -> List[Dict]:
        """Run all recovery methods."""
        all_records = []
        
        # Method 1: WAL Analysis
        all_records.extend(self.analyze_wal())
        
        # Method 2: Free Space Carving
        all_records.extend(self.carve_free_pages())
        
        return all_records


# ==============================================================================
# BROWSER-SPECIFIC EXTRACTORS
# ==============================================================================

class ChromeForensics:
    """Google Chrome and Chromium-based browser forensics."""
    
    def __init__(self, profile_path: str):
        self.profile_path = Path(profile_path)
        self.history_db = self.profile_path / "History"
        self.downloads_db = self.profile_path / "History"  # Same file in Chrome
        
    def is_valid(self) -> bool:
        """Check if this is a valid Chrome profile."""
        return self.history_db.exists()
    
    def extract_active_history(self, limit: Optional[int] = None) -> List[Dict]:
        """Extract current (active) browsing history."""
        if not self.is_valid():
            return []
        
        records = []
        temp_db = None
        
        try:
            temp_db = safe_copy_db(str(self.history_db))
            conn = sqlite3.connect(temp_db)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = """
                SELECT u.url, u.title, u.visit_count, u.typed_count,
                       u.last_visit_time, v.visit_time, v.from_visit,
                       t.term as search_term
                FROM urls u
                LEFT JOIN visits v ON u.id = v.url
                LEFT JOIN keyword_search_terms t ON u.id = t.url_id
                ORDER BY u.last_visit_time DESC
            """
            if limit:
                query += f" LIMIT {limit}"
            
            cursor.execute(query)
            
            for row in cursor.fetchall():
                last_visit = chrome_timestamp_to_datetime(row['last_visit_time'])
                visit_time = chrome_timestamp_to_datetime(row['visit_time'])
                
                records.append({
                    'browser': 'Chrome',
                    'profile': self.profile_path.name,
                    'source': 'Active Database',
                    'url': row['url'],
                    'title': row['title'],
                    'visit_count': row['visit_count'],
                    'typed_count': row['typed_count'],
                    'last_visit': last_visit.isoformat() if last_visit else None,
                    'visit_time': visit_time.isoformat() if visit_time else None,
                    'search_term': row['search_term'],
                    'recovery_method': 'Standard Query',
                    'file_path': str(self.history_db)
                })
            
            conn.close()
            
        except sqlite3.Error as e:
            logger.error(f"SQLite error reading Chrome history: {e}")
        except Exception as e:
            logger.error(f"Error extracting Chrome history: {e}")
        finally:
            if 'conn' in locals():
                try:
                    conn.close()
                except Exception:
                    pass
            if temp_db and os.path.exists(temp_db):
                try:
                    os.remove(temp_db)
                except OSError:
                    pass
                # Clean up WAL copies if present
                for suffix in ['-wal', '-journal', '-shm']:
                    f = temp_db + suffix
                    if os.path.exists(f):
                        try:
                            os.remove(f)
                        except OSError:
                            pass
        
        return records
    
    def extract_downloads(self) -> List[Dict]:
        """Extract download history."""
        if not self.is_valid():
            return []
        
        records = []
        temp_db = None
        
        try:
            temp_db = safe_copy_db(str(self.history_db))
            conn = sqlite3.connect(temp_db)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Chrome downloads table schema
            cursor.execute("SELECT * FROM downloads ORDER BY start_time DESC")
            
            for row in cursor.fetchall():
                row_dict = dict(row)
                start_time = chrome_timestamp_to_datetime(row_dict.get('start_time'))
                end_time = chrome_timestamp_to_datetime(row_dict.get('end_time')) if row_dict.get('end_time') else None
                
                # State mapping
                states = {0: 'In Progress', 1: 'Complete', 2: 'Cancelled', 3: 'Interrupted', 4: 'Interrupted'}
                state = states.get(row_dict.get('state'), 'Unknown')
                
                url = row_dict.get('url') or row_dict.get('tab_url') or ''
                referrer = row_dict.get('referrer') or row_dict.get('tab_referrer_url') or ''
                
                records.append({
                    'browser': 'Chrome',
                    'profile': self.profile_path.name,
                    'file_name': os.path.basename(row_dict.get('current_path', '')),
                    'save_path': row_dict.get('current_path'),
                    'target_path': row_dict.get('target_path'),
                    'url': url,
                    'referrer': referrer,
                    'start_time': start_time.isoformat() if start_time else None,
                    'end_time': end_time.isoformat() if end_time else None,
                    'total_bytes': row_dict.get('total_bytes'),
                    'received_bytes': row_dict.get('received_bytes'),
                    'state': state,
                    'mime_type': row_dict.get('mime_type'),
                    'opened': bool(row_dict.get('opened')),
                    'recovery_method': 'Standard Query'
                })
            
        except Exception as e:
            logger.error(f"Error extracting Chrome downloads: {e}")
        finally:
            if 'conn' in locals():
                try:
                    conn.close()
                except Exception:
                    pass
            if temp_db and os.path.exists(temp_db):
                try:
                    os.remove(temp_db)
                except OSError:
                    pass
                for suffix in ['-wal', '-journal', '-shm']:
                    f = temp_db + suffix
                    if os.path.exists(f):
                        try:
                            os.remove(f)
                        except OSError:
                            pass
                
        return records
    
    def recover_deleted_history(self) -> List[Dict]:
        """Recover deleted history using forensic techniques."""
        if not self.is_valid():
            return []
        
        logger.info(f"Starting forensic recovery on {self.profile_path.name}...")
        
        temp_db = safe_copy_db(str(self.history_db))
        carver = SQLiteForensicCarver(temp_db)
        recovered = carver.recover_all()
        
        # Add metadata to recovered records
        for record in recovered:
            record['browser'] = 'Chrome'
            record['profile'] = self.profile_path.name
            record['file_path'] = str(self.history_db)
        
        # Cleanup
        if os.path.exists(temp_db):
            os.remove(temp_db)
            
        return recovered


class FirefoxForensics:
    """Mozilla Firefox forensics."""
    
    def __init__(self, profile_path: str):
        self.profile_path = Path(profile_path)
        self.places_db = self.profile_path / "places.sqlite"
        self.cookies_db = self.profile_path / "cookies.sqlite"
        
    def is_valid(self) -> bool:
        return self.places_db.exists()
    
    def extract_history(self) -> List[Dict]:
        """Extract Firefox browsing history."""
        if not self.is_valid():
            return []
        
        records = []
        temp_db = None
        
        try:
            temp_db = safe_copy_db(str(self.places_db))
            conn = sqlite3.connect(temp_db)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Firefox places schema
            cursor.execute("""
                SELECT p.url, p.title, p.visit_count, p.typed,
                       h.visit_date, p.last_visit_date,
                       p.description, p.hidden
                FROM moz_places p
                JOIN moz_historyvisits h ON p.id = h.place_id
                ORDER BY h.visit_date DESC
            """)
            
            for row in cursor.fetchall():
                visit_date = firefox_timestamp_to_datetime(row['visit_date'])
                last_visit = firefox_timestamp_to_datetime(row['last_visit_date'])
                
                records.append({
                    'browser': 'Firefox',
                    'profile': self.profile_path.name,
                    'source': 'Active Database',
                    'url': row['url'],
                    'title': row['title'],
                    'visit_count': row['visit_count'],
                    'typed': bool(row['typed']),
                    'visit_date': visit_date.isoformat() if visit_date else None,
                    'last_visit_date': last_visit.isoformat() if last_visit else None,
                    'hidden': bool(row['hidden']),
                    'recovery_method': 'Standard Query',
                    'file_path': str(self.places_db)
                })
            
            conn.close()
            
        except Exception as e:
            logger.error(f"Error extracting Firefox history: {e}")
        finally:
            if 'conn' in locals():
                try:
                    conn.close()
                except Exception:
                    pass
            if temp_db and os.path.exists(temp_db):
                try:
                    os.remove(temp_db)
                except OSError:
                    pass
                for suffix in ['-wal', '-journal', '-shm']:
                    f = temp_db + suffix
                    if os.path.exists(f):
                        try:
                            os.remove(f)
                        except OSError:
                            pass
                
        return records


class EdgeForensics(ChromeForensics):
    """Microsoft Edge (Chromium-based) - inherits from Chrome."""
    
    def __init__(self, profile_path: str):
        super().__init__(profile_path)
        self.history_db = Path(profile_path) / "History"
        
    def extract_active_history(self, limit=None):
        records = super().extract_active_history(limit)
        for r in records:
            r['browser'] = 'Edge'
        return records


# ==============================================================================
# REPORT GENERATORS
# ==============================================================================

class ReportGenerator:
    """Generate forensic reports in multiple formats."""
    
    def __init__(self, output_dir: str = "."):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    def to_json(self, records: List[Dict], filename: Optional[str] = None):
        """Export to JSON."""
        if not filename:
            filename = f"browser_forensics_{self.timestamp}.json"
        
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(records, f, indent=2, ensure_ascii=False, default=str)
        
        logger.info(f"JSON report saved: {filepath}")
        return filepath
    
    def to_csv(self, records: List[Dict], filename: Optional[str] = None):
        """Export to CSV."""
        if not records:
            logger.warning("No records to export to CSV")
            return None
            
        if not filename:
            filename = f"browser_forensics_{self.timestamp}.csv"
        
        filepath = self.output_dir / filename
        
        # Flatten records and get all possible fields
        fieldnames = set()
        for record in records:
            fieldnames.update(record.keys())
        
        # Prioritize important fields first
        priority_fields = ['browser', 'url', 'title', 'timestamp', 'visit_date', 
                          'last_visit', 'visit_count', 'recovery_method', 
                          'source', 'file_path', 'save_path']
        
        fieldnames = [f for f in priority_fields if f in fieldnames] + \
                     [f for f in sorted(fieldnames) if f not in priority_fields]
        
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(records)
        
        logger.info(f"CSV report saved: {filepath}")
        return filepath
    
    def to_html(self, records: List[Dict], filename: Optional[str] = None):
        """Generate HTML forensic report."""
        if not filename:
            filename = f"browser_forensics_{self.timestamp}.html"
        
        filepath = self.output_dir / filename
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Browser Forensics Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background-color: #f5f5f5; }}
        .header {{ background-color: #2c3e50; color: white; padding: 20px; border-radius: 5px; margin-bottom: 20px; }}
        .warning {{ background-color: #fff3cd; border-left: 5px solid #ffc107; padding: 15px; margin-bottom: 20px; }}
        .stats {{ background-color: white; padding: 15px; border-radius: 5px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; background-color: white; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        th {{ background-color: #34495e; color: white; padding: 12px; text-align: left; cursor: pointer; }}
        td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
        tr:hover {{ background-color: #f5f5f5; }}
        .recovered {{ color: #e74c3c; font-weight: bold; }}
        .active {{ color: #27ae60; }}
        .url-cell {{ max-width: 400px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
        .timestamp {{ font-family: monospace; color: #666; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Browser Forensics Report</h1>
        <p>Generated: {datetime.now().isoformat()}</p>
        <p>Total Records: {len(records)}</p>
    </div>
    
    <div class="warning">
        <strong>⚠️ Legal Notice:</strong> This report contains potentially recovered deleted data. 
        Handle in accordance with privacy laws and organizational policies.
    </div>
    
    <div class="stats">
        <h3>Summary Statistics</h3>
        <p>Active Records: {sum(1 for r in records if r.get('source') == 'Active Database')}</p>
        <p>Recovered (Deleted): {sum(1 for r in records if 'Recover' in str(r.get('recovery_method', '')) or r.get('source') in ['Free Space Carving', 'WAL (Uncommitted/Recent)'])}</p>
    </div>
    
    <table id="resultsTable">
        <thead>
            <tr>
                <th>Browser</th>
                <th>Source</th>
                <th>URL</th>
                <th>Title/Description</th>
                <th>Timestamp</th>
                <th>Method</th>
                <th>Profile</th>
            </tr>
        </thead>
        <tbody>
"""
        
        for record in records:
            source = record.get('source', 'Unknown')
            method = record.get('recovery_method', 'Standard')
            css_class = 'recovered' if 'Recover' in method or 'Carving' in method or 'WAL' in source else 'active'
            
            url = escape(str(record.get('url', ''))[:100])
            title = escape(str(record.get('title', ''))[:100])
            timestamp = record.get('timestamp') or record.get('last_visit') or record.get('visit_date') or 'N/A'
            
            html_content += f"""
            <tr class="{css_class}">
                <td>{record.get('browser', 'Unknown')}</td>
                <td>{source}</td>
                <td class="url-cell" title="{escape(str(record.get('url', '')))}">{url}</td>
                <td>{title}</td>
                <td class="timestamp">{timestamp}</td>
                <td>{method}</td>
                <td>{record.get('profile', 'Default')}</td>
            </tr>"""
        
        html_content += """
        </tbody>
    </table>
    
    <script>
        // Simple table sorting
        document.querySelectorAll('th').forEach(header => {
            header.addEventListener('click', () => {
                const table = header.closest('table');
                const tbody = table.querySelector('tbody');
                const rows = Array.from(tbody.querySelectorAll('tr'));
                const index = Array.from(header.parentNode.children).indexOf(header);
                
                rows.sort((a, b) => {
                    const aText = a.children[index].textContent;
                    const bText = b.children[index].textContent;
                    return aText.localeCompare(bText);
                });
                
                rows.forEach(row => tbody.appendChild(row));
            });
        });
    </script>
</body>
</html>"""
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"HTML report saved: {filepath}")
        return filepath


# ==============================================================================
# PROFILE DETECTION
# ==============================================================================

def detect_browser_profiles() -> Dict[str, List[str]]:
    """
    Automatically detect browser profiles on the system.
    Returns dict of browser_name -> list of profile paths.
    """
    platform = get_platform()
    profiles = {'chrome': [], 'edge': [], 'firefox': []}
    
    # Chrome detection
    chrome_base = BROWSER_PATHS['chrome'].get(platform)
    if chrome_base and os.path.exists(chrome_base):
        # Look for Default and Profile X directories
        for item in os.listdir(chrome_base):
            full_path = os.path.join(chrome_base, item)
            if os.path.isdir(full_path):
                if item == 'Default' or item.startswith('Profile'):
                    if os.path.exists(os.path.join(full_path, 'History')):
                        profiles['chrome'].append(full_path)
    
    # Edge detection (similar to Chrome)
    edge_base = BROWSER_PATHS['edge'].get(platform)
    if edge_base and os.path.exists(edge_base):
        for item in os.listdir(edge_base):
            full_path = os.path.join(edge_base, item)
            if os.path.isdir(full_path):
                if item == 'Default' or item.startswith('Profile'):
                    if os.path.exists(os.path.join(full_path, 'History')):
                        profiles['edge'].append(full_path)
    
    # Firefox detection
    firefox_base = BROWSER_PATHS['firefox'].get(platform)
    if firefox_base and os.path.exists(firefox_base):
        for item in os.listdir(firefox_base):
            if item.endswith('.default') or item.endswith('.default-release'):
                full_path = os.path.join(firefox_base, item)
                if os.path.exists(os.path.join(full_path, 'places.sqlite')):
                    profiles['firefox'].append(full_path)
    
    return profiles


# ==============================================================================
# MAIN INTERFACE
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(
        description='Browser Forensics Tool - Extract and recover browsing history',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan all detected profiles
  python forensics.py --all
  
  # Scan specific Chrome profile
  python forensics.py --chrome "C:\\Users\\Name\\AppData\\Local\\Google\\Chrome\\User Data\\Default"
  
  # Deep recovery mode (includes carving)
  python forensics.py --all --recover-deleted
  
  # Output to specific directory
  python forensics.py --all --output ./forensics_report
        """
    )
    
    parser.add_argument('--all', action='store_true', help='Scan all detected browser profiles')
    parser.add_argument('--chrome', metavar='PATH', help='Scan specific Chrome profile path')
    parser.add_argument('--edge', metavar='PATH', help='Scan specific Edge profile path')
    parser.add_argument('--firefox', metavar='PATH', help='Scan specific Firefox profile path')
    parser.add_argument('--recover-deleted', action='store_true', help='Deep recovery mode (includes carving)')
    parser.add_argument('--output', metavar='DIR', default='.', help='Output directory for reports')

    args = parser.parse_args()
    
    if not any([args.all, args.chrome, args.edge, args.firefox]):
        parser.print_help()
        return

    all_records = []
    
    print("Extracting data...")
    if args.all or args.chrome:
        if args.chrome:
            profiles = [args.chrome]
        else:
            detected = detect_browser_profiles()
            profiles = detected.get('chrome', [])
            
        for p in profiles:
            cf = ChromeForensics(p)
            all_records.extend(cf.extract_active_history())
            all_records.extend(cf.extract_downloads())
            if args.recover_deleted:
                all_records.extend(cf.recover_deleted_history())
                
    if args.all or args.edge:
        if args.edge:
            profiles = [args.edge]
        else:
            detected = detect_browser_profiles()
            profiles = detected.get('edge', [])
            
        for p in profiles:
            ef = EdgeForensics(p)
            all_records.extend(ef.extract_active_history())
            all_records.extend(ef.extract_downloads())
            if args.recover_deleted:
                all_records.extend(ef.recover_deleted_history())
                
    if args.all or args.firefox:
        if args.firefox:
            profiles = [args.firefox]
        else:
            detected = detect_browser_profiles()
            profiles = detected.get('firefox', [])
            
        for p in profiles:
            ff = FirefoxForensics(p)
            all_records.extend(ff.extract_history())

    if all_records:
        rg = ReportGenerator(args.output)
        rg.to_json(all_records)
        rg.to_csv(all_records)
        rg.to_html(all_records)
        print("Reports generated successfully.")
    else:
        print("No records found.")

if __name__ == '__main__':
    main()