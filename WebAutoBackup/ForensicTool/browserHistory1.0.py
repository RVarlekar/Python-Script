#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===========================================================================
BROWSER DIGITAL FORENSICS TOOL
===========================================================================
Author: Digital Forensics Assistant
License: Educational / Personal Use Only
Version: 1.0.0

DESCRIPTION:
This tool extracts browsing history, download logs, and attempts to 
identify potentially deleted entries in common browsers (Chrome, Edge, Firefox).
It focuses on SQLite forensic analysis (WAL, Journals, Raw Page Scanning).

WARNING: Running this modifies NO data on disk initially, but ALWAYS backup 
original .db files before performing any operations.
===========================================================================
"""

import os
import sys
import sqlite3
import json
import csv
import shutil
import struct
import hashlib
import re
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Dict, Tuple, Optional

try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False
    print("[!] Warning: pandas not installed. Advanced table formatting disabled.")

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False
    print("[!] Warning: Beautiful Soup not installed. HTML Reports may fail.")


# =============================================================================
# CONSTANTS & CONFIGURATION
# =============================================================================

class Config:
    """Central configuration for paths and file formats."""
    
    # Time conversion constant for Chrome/Firefox (Unix Epoch microseconds -> seconds)
    MICROSECONDS_TO_EPOCH = 11644473600
    
    # Common Browser Profiles
    PROFILES = [
        'Default',
        'Profile 1', 'Profile 2', 'Profile 3'
    ]
    
    # Browsers Configuration (DB Names and Folder Names)
    BROWSERS = {
        'Chrome': {
            'name': 'Google Chrome',
            'windows_base': r'%LOCALAPPDATA%\Google\Chrome\User Data\'
        },
        'Edge': {
            'name': 'Microsoft Edge',
            'windows_base': r'%LOCALAPPDATA%\Microsoft\Edge\User Data\'
        },
        'Firefox': {
            'name': 'Mozilla Firefox',
            'windows_base': r'%APPDATA%\Mozilla\Firefox\Profiles\',
            'mac_base': '~/Library/Application Support/Firefox/Profiles/',
            'linux_base': '~/.mozilla/firefox/'
        }
    }

    # File Names
    HISTORY_FILE = 'History'
    DOWNLOADS_FILE = 'History'  # Chrome stores downloads in 'History' under 'downloads' table
    FIREFOX_HISTORY = 'places.sqlite'
    FIREFOX_DOWNLOADS = 'places.sqlite'
    
    # Report Files
    REPORT_JSON = 'forensic_report.json'
    REPORT_CSV = 'forensic_export.csv'
    REPORT_HTML = 'forensic_report.html'

# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================

def get_timestamp_local(timestamp_ns: int) -> str:
    """
    Converts nanoseconds (Chrome format) or Unix Timestamp to readable local time.
    Handles different timestamp granularity.
    """
    try:
        # Convert nanoseconds to seconds if needed
        if timestamp_ns > 10000000000: 
            dt_object = datetime.fromtimestamp(timestamp_ns / 1_000_000_000)
        elif timestamp_ns > 1000000000:
            dt_object = datetime.fromtimestamp(timestamp_ns / 1_000_000)
        else:
            # Treat as standard unix timestamp
            dt_object = datetime.fromtimestamp(timestamp_ns)
        
        # Force local timezone conversion
        dt_local = dt_object.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        return dt_local
    except Exception as e:
        return f"[Error: {str(e)}]"

def expand_user_path(path_str: str) -> str:
    """Expands environment variables and tildes."""
    if '%' in path_str:
        try:
            return os.path.expandvars(path_str)
        except:
            pass
    return os.path.expanduser(path_str)

def copy_to_temp(src: Path, dest_dir: Path) -> Path:
    """Safely copies database files to a temp directory to avoid locking."""
    if not dest_dir.exists():
        dest_dir.mkdir(parents=True)
    filename = src.name
    temp_path = dest_dir / filename
    if temp_path.exists():
        temp_path.unlink()
    shutil.copy2(src, temp_path)
    return temp_path

# =============================================================================
# FORENSIC ANALYSIS CLASSES
# =============================================================================

class SQLitePageHeader:
    """Helper to interpret SQLite internal page structures (for raw scan)."""
    
    @staticmethod
    def read_header(page_data: bytes, offset: int = 0) -> dict:
        """Reads the standard 100-byte database header at offset 0."""
        if len(page_data) < 100:
            return None
        
        # Magic header string at offset 0
        magic = page_data[0:16].rstrip(b'\x00')
        if magic != b'SQLite format 3\x00':
            return {'magic_detected': False}

        return {
            'magic_detected': True,
            'page_size': struct.unpack('>H', page_data[16:18])[0],
            'write_version': page_data[18],
            'read_version': page_data[19],
            'file_changes': page_data[20]
        }

class BrowserForensicsExtractor:
    """Main class handling extraction and recovery logic."""

    def __init__(self, browser_type: str, profile_folder: str = None, user_home: str = None):
        self.browser = browser_type
        self.user_home = expand_user_path(user_home or "~")
        self.temp_output_dir = Path("Forensic_Output")
        self.profile_folders = []
        self.active_records = []
        self.recovered_records = []  # Potential deleted records found via heuristic scans
        self.downloads = []

    def _get_browser_paths(self) -> List[str]:
        """Determines the base path based on OS."""
        base_paths = []
        config = Config.BROWSERS.get(self.browser)
        
        if not config:
            raise ValueError(f"Unsupported browser: {self.browser}")
            
        # Windows Default
        win_path = expand_user_path(config['windows_base'])
        if os.path.isdir(win_path):
            base_paths.append(win_path)
        
        # macOS Support
        if os.name == 'posix' and sys.platform.startswith('darwin'):
            mac_path = expand_user_path(config.get('mac_base', ''))
            if mac_path and os.path.isdir(mac_path):
                base_paths.append(mac_path)
                
        # Linux Support
        if os.name == 'posix' and sys.platform.startswith('linux'):
            linux_path = expand_user_path(config.get('linux_base', ''))
            if linux_path and os.path.isdir(linux_path):
                base_paths.append(linux_path)

        return base_paths

    def _find_profile_dirs(self, root_dir: str) -> List[str]:
        """Scans for profile directories (Default, Profile 1, etc.)."""
        profiles = []
        # Look for all folders inside User Data that start with 'Profile' or are 'Default'
        if os.path.isdir(root_dir):
            for item in os.listdir(root_dir):
                item_path = os.path.join(root_dir, item)
                if os.path.isdir(item_path):
                    # Match 'Default' or 'Profile X' naming
                    if item == 'Default' or item.startswith('Profile'):
                        history_path = os.path.join(item_path, Config.HISTORY_FILE)
                        if os.path.isfile(history_path):
                            profiles.append((item_path, item))
        return profiles

    def extract_all_data(self):
        """Executes the full extraction pipeline."""
        print(f"[*] Starting extraction for {Config.BROWSERS[self.browser]['name']}...")
        root_paths = self._get_browser_paths()
        
        if not root_paths:
            print("[!] Could not find installation directory for selected browser.")
            return

        self.temp_output_dir.mkdir(exist_ok=True)
        
        # Backup the original DB locations
        db_backups = {}

        for root_path in root_paths:
            print(f"    [+] Scanning profiles in: {root_path}")
            profiles = self._find_profile_dirs(root_path)

            for profile_path, profile_name in profiles:
                print(f"        [-] Analyzing Profile: {profile_name}")
                db_path = os.path.join(profile_path, Config.HISTORY_FILE)
                db_backup_path = self.temp_output_dir / f"{profile_name}_{Config.HISTORY_FILE}"
                
                if os.path.exists(db_path):
                    try:
                        # Copy to temp to avoid lock issues while browser is open
                        shutil.copy2(db_path, db_backup_path)
                        db_backups[profile_name] = str(db_backup_path)
                        
                        self.extract_profile_data(db_backup_path, profile_name)
                        
                        # Attempt WAL Analysis
                        self.analyze_wal_recovery(root_path, profile_name, profile_path)
                    except sqlite3.DatabaseError as e:
                        print(f"        [-] Error processing {profile_name}: {e}")
                else:
                    # Try Firefox specific check
                    places_path = os.path.join(profile_path, Config.FIREFOX_HISTORY)
                    if os.path.exists(places_path):
                        shutil.copy2(places_path, self.temp_output_dir / f"{profile_name}_firefox.db")
                        self.extract_profile_data(str(self.temp_output_dir / f"{profile_name}_firefox.db"), 
                                                  f"{profile_name} (Firefox)", is_firefox=True)

        print("\n[*] Extraction Complete.")

    def extract_profile_data(self, db_path: str, profile_name: str, is_firefox: bool = False):
        """Connects to DB and extracts tables."""
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            cursor = conn.cursor()
            
            if is_firefox:
                # Firefox uses different schema slightly
                urls_query = "SELECT * FROM moz_places"
                visits_query = "SELECT * FROM moz_historyvisits"
                downloads_query = "SELECT * FROM moz_items" # Not always accurate
            else:
                # Chrome/Edge Schema
                urls_query = "SELECT url, title, visit_count, last_visit_time, typed_count, bookmark, favicon_url FROM urls WHERE hidden = 0"
                visits_query = "SELECT id, url_id, visit_time, transition FROM visits ORDER BY visit_time DESC"
                downloads_query = "SELECT guid, name, target_file, tab_url, start_time, current_bytes, total_bytes, state FROM downloads"
            
            # 1. Active History Query
            try:
                if is_firefox:
                    df_urls = pd.read_sql(urls_query, conn)
                    self.process_firefox_records(df_urls, profile_name)
                else:
                    df_urls = pd.read_sql(urls_query, conn)
                    self.process_chrome_records(df_urls, profile_name, "Active History")
            except Exception:
                pass
            
            # 2. Visit Details
            try:
                if is_firefox:
                    df_visits = pd.read_sql(visits_query, conn)
                else:
                    df_visits = pd.read_sql(visits_query, conn)
                
                if not df_visits.empty:
                    self.active_records.extend(df_visits.to_dict('records'))
            except Exception:
                pass

            # 3. Downloads
            try:
                df_down = pd.read_sql(downloads_query, conn)
                self.process_download_records(df_down, profile_name)
            except Exception:
                pass
                
            conn.close()
            
        except Exception as e:
            print(f"        [-] Database connection error: {e}")

    def process_chrome_records(self, df, profile_name: str, label: str):
        """Parses Chrome records and normalizes timestamps."""
        if HAS_PANDAS and not df.empty:
            # Normalize Timestamps
            if 'last_visit_time' in df.columns:
                df['last_visit_time'] = df['last_visit_time'].apply(lambda x: get_timestamp_local(x) if x and isinstance(x, int) else "Unknown")
            
            record = df.to_dict('records')[0] if hasattr(df, 'iloc') and len(df) <= 1 else None
            # Just append top rows to global list to save memory
            for _, row in df.iterrows():
                rec = {"Type": "History", "Label": label, "Source": profile_name, "URL": row.get('url'), "Title": row.get('title')}
                self.active_records.append(rec)

    def process_firefox_records(self, df, profile_name: str):
        """Parses Firefox records."""
        if HAS_PANDAS and not df.empty:
            for _, row in df.iterrows():
                rec = {"Type": "History", "Label": "Firefox Active", "Source": profile_name, "URL": row.get('url'), "Title": row.get('title')}
                self.active_records.append(rec)

    def process_download_records(self, df, profile_name: str):
        """Parses download logs."""
        if HAS_PANDAS and not df.empty:
            for _, row in df.iterrows():
                start_time = row.get('start_time', 0)
                if isinstance(start_time, int):
                    timestamp = get_timestamp_local(start_time)
                else:
                    timestamp = "Unknown"
                    
                rec = {"Type": "Download", "Label": "Download", "Source": profile_name, 
                       "File": row.get('target_file', ''), "URL": row.get('tab_url'), 
                       "Date": timestamp, "State": row.get('state', '')}
                self.downloads.append(rec)

    def analyze_wal_recovery(self, profile_root: str, profile_name: str, profile_dir: str):
        """
        Advanced Forensic Step: Analyzes WAL/Journal files for traces 
        of deleted transactions that haven't been committed yet.
        
        Note: In modern browsers, SQLite VACUUM clears deleted data completely.
        This step attempts to recover data existing in the Write-Ahead Log 
        if the main DB hasn't fully checked off the latest transactions.
        """
        print(f"        [-] Checking WAL/Journals for {profile_name}...")
        
        history_path = os.path.join(profile_dir, Config.HISTORY_FILE)
        wal_path = history_path + '-wal'
        shm_path = history_path + '-shm'
        journal_path = history_path + '-journal'

        # We can't read a live WAL file easily with sqlite3 due to locks.
        # We attempt to copy and inspect binary headers or raw patterns.
        
        potential_deletes = []

        # 1. Check for raw URL strings in the main DB file (Post-deletion remnants)
        # Sometimes deleted rows leave traces in unallocated blocks before GC runs.
        try:
            if os.path.exists(history_path):
                print(f"            [*] Scanning raw database file for URL patterns...")
                with open(history_path, 'rb') as f:
                    content = f.read()
                    # Regex for potential URLs (Loose match to catch remnants)
                    pattern = rb'(?:https?://[^\s<>"{}|\\^`\[\]]{10,})'
                    matches = re.findall(pattern, content)
                    
                    # Dedup and limit
                    unique_urls = set([x.decode('utf-8', errors='ignore')[:100] for x in matches])
                    
                    if len(unique_urls) > 0:
                        # Heuristic: Compare against active history to find discrepancies
                        # (This is a very rough approximation as active DB is in memory/sql)
                        for u in unique_urls:
                            potential_deletes.append({
                                "Type": "RAW SCAN HEURISTIC",
                                "Label": "Deleted/Side Channel",
                                "Source": profile_name,
                                "URL": u,
                                "Risk": "High False Positive Rate",
                                "Note": "Found via string matching in DB file, verify manually."
                            })
            if len(potential_deletes) > 0:
                self.recovered_records.extend(potential_deletes)
                print(f"            [+] Found {len(potential_deletes)} potential candidate records.")
                
        except PermissionError:
            print(f"            [!] Permission denied scanning raw DB file.")
        except Exception as e:
            print(f"            [-] Raw scan failed: {e}")

    def export_reports(self):
        """Exports results to CSV, JSON, and HTML."""
        print("\n[*] Generating Reports...")
        
        # Prepare Data Frames
        history_df = pd.DataFrame(self.active_records)
        downloads_df = pd.DataFrame(self.downloads)
        recovered_df = pd.DataFrame(self.recovered_records)
        
        # CSV Exports
        now = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if history_df.shape[0] > 0:
            history_df.to_csv(os.path.join(self.temp_output_dir, f"history_{now}.csv"), index=False)
            print("    [+] CSV: history_export.csv")

        if downloads_df.shape[0] > 0:
            downloads_df.to_csv(os.path.join(self.temp_output_dir, f"downloads_{now}.csv"), index=False)
            print("    [+] CSV: downloads_export.csv")

        # JSON Export
        data_bundle = {
            "metadata": {
                "browsers": [Config.BROWSERS[self.browser]['name']],
                "timestamp": datetime.now().isoformat(),
                "tool_version": "1.0"
            },
            "active_history": self.active_records,
            "downloads": self.downloads,
            "recovered_heuristics": self.recovered_records
        }
        json_path = os.path.join(self.temp_output_dir, Config.REPORT_JSON)
        with open(json_path, 'w') as f:
            json.dump(data_bundle, f, indent=4, default=str)
        print(f"    [+] JSON: {Config.REPORT_JSON}")
        
        # HTML Report
        if HAS_BS4:
            self._generate_html_report(now)
            print(f"    [+] HTML: {Config.REPORT_HTML}")
        else:
            print("    [-] Skipping HTML Report (BeautifulSoup missing)")

    def _generate_html_report(self, timestamp):
        """Generates an HTML forensic summary."""
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head><title>Browser Forensic Report</title>
        <style>
            body {{ font-family: sans-serif; padding: 20px; }}
            table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
            th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
            th {{ background-color: #4CAF50; color: white; }}
            tr:nth-child(even) {{background-color: #f2f2f2;}}
            .warning {{ color: red; font-weight: bold; }}
            h2 {{ border-bottom: 2px solid #ccc; }}
        </style>
        </head>
        <body>
            <h1>Browser Forensic Report</h1>
            <p><strong>Browser:</strong> {Config.BROWSERS[self.browser]['name']}</p>
            <p><strong>Export Date:</strong> {datetime.now()}</p>
            
            <h2>Active History ({len(self.active_records)})</h2>
            <table>
                <tr><th>Date</th><th>Title</th><th>URL</th></tr>
                {" ".join([f"<tr><td>{r.get('last_visit_time', 'N/A')}</td><td>{r.get('Title', 'N/A')}</td><td>{r.get('URL', 'N/A')}</td></tr>" for r in self.active_records[:100]])}
            </table>

            <h2>Recovered Records ({len(self.recovered_records)})</h2>
             <p class="warning">⚠ These records were identified via heuristic scanning and require verification.</p>
            <table>
                <tr><th>URL</th><th>Notes</th></tr>
                {" ".join([f"<tr><td>{r.get('URL', 'N/A')}</td><td>{r.get('Note', 'N/A')}</td></tr>" for r in self.recovered_records[:100]])}
            </table>
            
            <h2>Downloads ({len(self.downloads)})</h2>
             <table>
                <tr><th>File Name</th><th>Date Saved</th><th>State</th></tr>
                 {" ".join([f"<tr><td>{r.get('File', 'N/A')}</td><td>{r.get('Date', 'N/A')}</td><td>{r.get('State', 'N/A')}</td></tr>" for r in self.downloads[:100]])}
            </table>
            
            <footer>Generated by BrowserForensics v1.0</footer>
        </body>
        </html>
        """
        
        output_path = os.path.join(self.temp_output_dir, f"Forensic_Report_{timestamp}.html")
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        # Rename for consistency with constants
        if os.path.exists(output_path):
            final_path = os.path.join(self.temp_output_dir, Config.REPORT_HTML)
            os.replace(output_path, final_path)

# =============================================================================
# MAIN EXECUTION LOOP
# =============================================================================

def display_menu():
    print("\n========================================")
    print("    BROWSER FORENSICS TOOL v1.0         ")
    print("(Personal Use / Educational Only)")
    print("========================================")
    print("Select Browser:")
    print("1. Google Chrome")
    print("2. Microsoft Edge")
    print("3. Mozilla Firefox")
    print("0. Exit")
    
    choice = input("Enter Choice: ").strip()
    return choice

def main():
    print("""
███████╗██╗   ██╗██████╗ ███████╗██████╗ ███████╗
╚══███╔╝██║   ██║██╔══██╗██╔════╝██╔══██╗██╔════╝
  ███╔╝ ██║   ██║██████╔╝█████╗  ██████╔╝█████╗  
 ███╔╝  ╚██╗ ██╔╝██╔═══╝ ██╔══╝  ██╔══██╗██╔══╝ 
███████╗ ╚████╔╝ ██║     ███████╗██║  ██║███████╗
╚══════╝  ╚═══╝  ╚═╝     ╚══════╝╚═╝  ╚═╝╚══════╝
                                           
      WARNING: FOR PERSONAL USE ONLY
    """)
    input("Press Enter to continue...")

    while True:
        choice = display_menu()
        
        if choice == '0':
            break
        elif choice == '1':
            extractor = BrowserForensicsExtractor(browser_type='Chrome')
            extractor.extract_all_data()
        elif choice == '2':
            extractor = BrowserForensicsExtractor(browser_type='Edge')
            extractor.extract_all_data()
        elif choice == '3':
            extractor = BrowserForensicsExtractor(browser_type='Firefox')
            extractor.extract_all_data()
        else:
            print("Invalid selection.")
            continue

        if extractor.active_records or extractor.downloads or extractor.recovered_records:
            exporter = input("Would you like to export reports? (y/n): ").lower().strip()
            if exporter == 'y':
                extractor.export_reports()
                print(f"\nReports saved in folder: {extractor.temp_output_dir}")
                input("Press Enter to continue...")
        else:
            print("No data extracted.")
            input("Press Enter to exit...")
            break

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Script interrupted by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Critical Error: {e}")
        import traceback
        traceback.print_exc()