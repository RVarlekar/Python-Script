from flask import Flask, render_template, request, jsonify
import pyodbc
import os
import subprocess
import forensics_db

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/stats")
def get_stats():
    try:
        conn = forensics_db.get_db_connection()
        cursor = conn.cursor()
        
        # Total records
        cursor.execute("SELECT COUNT(*) FROM history_records")
        total = cursor.fetchone()[0]
        
        # Recovered vs Active
        cursor.execute("SELECT status, COUNT(*) FROM history_records GROUP BY status")
        status_counts = dict(cursor.fetchall())
        recovered = sum(v for k, v in status_counts.items() if "RECOVERED" in str(k).upper())
        active = sum(v for k, v in status_counts.items() if "ACTIVE" in str(k).upper())
        
        # Records by browser
        cursor.execute("SELECT browser, COUNT(*) FROM history_records GROUP BY browser")
        browser_counts = dict(cursor.fetchall())

        conn.close()
        
        return jsonify({
            "total": total,
            "recovered": recovered,
            "active": active,
            "by_browser": browser_counts
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/records")
def get_records():
    limit = request.args.get("limit", 100, type=int)
    offset = request.args.get("offset", 0, type=int)
    
    try:
        conn = forensics_db.get_db_connection()
        cursor = conn.cursor()
        
        # Simple pagination query for MSSQL
        query = f"""
            SELECT id, extraction_date, browser, record_type, status, url, title, timestamp
            FROM history_records
            ORDER BY extraction_date DESC
            OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
        """
        cursor.execute(query, (offset, limit))
        
        # Convert row objects to dicts
        columns = [column[0] for column in cursor.description]
        records = [dict(zip(columns, row)) for row in cursor.fetchall()]
        
        conn.close()
        return jsonify(records)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/scan", methods=["POST"])
def run_scan():
    """Triggers the background script to run the forensic tool"""
    try:
        # Run the browserHistory2.0.py script with all options
        script_path = os.path.join(os.path.dirname(__file__), "browserHistory2.0.py")
        subprocess.Popen(["python", script_path, "--all", "--recover-deleted"])
        return jsonify({"message": "Scan started successfully! Check back later for new records."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    # Ensure database and table exist
    forensics_db.init_db()

    # Ensure templates and static directories exist
    os.makedirs(os.path.join(os.path.dirname(__file__), "templates"), exist_ok=True)
    os.makedirs(os.path.join(os.path.dirname(__file__), "static"), exist_ok=True)
    app.run(debug=True, port=5000)
