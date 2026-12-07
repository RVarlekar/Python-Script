import pyodbc
import logging
import os
from typing import List, Dict
from datetime import datetime

log = logging.getLogger("browser_forensics.db")

# =========================================================================
# MSSQL CONFIGURATION
# =========================================================================
# Update these values to match your Microsoft SQL Server instance.
MSSQL_SERVER = os.environ.get("MSSQL_SERVER", "DEVELOPER-RAHUL")
MSSQL_DATABASE = os.environ.get("MSSQL_DATABASE", "BrowserForensics")
MSSQL_DRIVER = os.environ.get("MSSQL_DRIVER", "{ODBC Driver 17 for SQL Server}")

MSSQL_USER = os.environ.get("MSSQL_USER", "sa")
MSSQL_PASSWORD = os.environ.get("MSSQL_PASSWORD", "")  # set in your environment; never hard-code it


def _conn_str(database: str) -> str:
    return (
        f"DRIVER={MSSQL_DRIVER};SERVER={MSSQL_SERVER};DATABASE={database};"
        f"UID={MSSQL_USER};PWD={MSSQL_PASSWORD};Encrypt=yes;TrustServerCertificate=yes;"
    )


def get_db_connection():
    """Establishes and returns a connection to the MSSQL database."""
    return pyodbc.connect(_conn_str(MSSQL_DATABASE))

def create_database_if_not_exists():
    """Connects to the master database and creates the target database if it doesn't exist."""
    conn_str = _conn_str("master")
    try:
        # autocommit must be True to run CREATE DATABASE
        conn = pyodbc.connect(conn_str, autocommit=True)
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM sys.databases WHERE name='{MSSQL_DATABASE}'")
        if not cursor.fetchone():
            log.info(f"Database {MSSQL_DATABASE} does not exist. Creating it...")
            cursor.execute(f"CREATE DATABASE {MSSQL_DATABASE}")
            log.info(f"Database {MSSQL_DATABASE} created successfully.")
        conn.close()
    except pyodbc.Error as e:
        log.error(f"Failed to check or create database: {e}")

def init_db():
    """Initializes the MSSQL database with the required schema."""
    create_database_if_not_exists()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Create the history_records table if it doesn't exist
        # Note: MSSQL does not support IF NOT EXISTS in CREATE TABLE natively
        # so we check object_id first.
        create_table_sql = """
        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='history_records' AND xtype='U')
        CREATE TABLE history_records (
            id INT IDENTITY(1,1) PRIMARY KEY,
            extraction_date DATETIME2,
            browser NVARCHAR(255),
            profile_name NVARCHAR(255),
            record_type NVARCHAR(50),
            status NVARCHAR(50),
            url NVARCHAR(MAX),
            title NVARCHAR(MAX),
            visit_count INT,
            timestamp NVARCHAR(255),
            timestamp_raw NVARCHAR(255),
            file_name NVARCHAR(MAX),
            save_path NVARCHAR(MAX),
            mime_type NVARCHAR(255),
            download_state NVARCHAR(50),
            search_term NVARCHAR(MAX),
            recovery_source NVARCHAR(MAX),
            source_file NVARCHAR(MAX),
            embedding NVARCHAR(MAX),
            domain NVARCHAR(255),
            category_label NVARCHAR(100),
            token_count INT,
            day_of_week NVARCHAR(50),
            hour_of_day INT,
            is_malicious BIT
        )
        """
        cursor.execute(create_table_sql)
        
        # Add columns to existing table if they don't exist
        add_columns_sql = """
        IF COL_LENGTH('history_records', 'embedding') IS NULL ALTER TABLE history_records ADD embedding NVARCHAR(MAX);
        IF COL_LENGTH('history_records', 'domain') IS NULL ALTER TABLE history_records ADD domain NVARCHAR(255);
        IF COL_LENGTH('history_records', 'category_label') IS NULL ALTER TABLE history_records ADD category_label NVARCHAR(100);
        IF COL_LENGTH('history_records', 'token_count') IS NULL ALTER TABLE history_records ADD token_count INT;
        IF COL_LENGTH('history_records', 'day_of_week') IS NULL ALTER TABLE history_records ADD day_of_week NVARCHAR(50);
        IF COL_LENGTH('history_records', 'hour_of_day') IS NULL ALTER TABLE history_records ADD hour_of_day INT;
        IF COL_LENGTH('history_records', 'is_malicious') IS NULL ALTER TABLE history_records ADD is_malicious BIT;
        """
        cursor.execute(add_columns_sql)
        
        conn.commit()
        conn.close()
        log.info(f"Initialized MSSQL database schema on {MSSQL_SERVER}.{MSSQL_DATABASE}")
    except pyodbc.Error as e:
        log.error(f"Failed to initialize MSSQL database: {e}")

def save_records_to_db(records: List[Dict]):
    """Saves a list of forensic records into the MSSQL database."""
    if not records:
        log.info("No records to save to the database.")
        return

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        extraction_date = datetime.now()
        inserted_count = 0

        insert_query = """
            INSERT INTO history_records (
                extraction_date, browser, profile_name, record_type, status, url, title, 
                visit_count, timestamp, timestamp_raw, file_name, save_path, 
                mime_type, download_state, search_term, recovery_source, source_file, embedding,
                domain, category_label, token_count, day_of_week, hour_of_day, is_malicious
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        for record in records:
            # Safely get values, defaulting to empty strings/zero
            values = (
                extraction_date,
                str(record.get("browser", "")),
                str(record.get("profile", "")),
                str(record.get("type", "")),
                str(record.get("status", "")),
                str(record.get("url", "")),
                str(record.get("title", "")),
                int(record.get("visit_count", 0) or 0),
                str(record.get("timestamp", "")),
                str(record.get("timestamp_raw", "")),
                str(record.get("file_name", "")),
                str(record.get("save_path", "")),
                str(record.get("mime_type", "")),
                str(record.get("state", "")), 
                str(record.get("search_term", "")),
                str(record.get("recovery_source", "")),
                str(record.get("source_file", "")),
                str(record.get("embedding", "")),
                str(record.get("domain", "")),
                str(record.get("category_label", "")),
                int(record.get("token_count", 0)),
                str(record.get("day_of_week", "")),
                int(record.get("hour_of_day", 0)) if record.get("hour_of_day") is not None else None,
                int(record.get("is_malicious", 0))
            )
            cursor.execute(insert_query, values)
            inserted_count += 1

        conn.commit()
        conn.close()
        log.info(f"Successfully saved {inserted_count} records into the MSSQL database.")
    except pyodbc.Error as e:
        log.error(f"Failed to save records to MSSQL database: {e}")
