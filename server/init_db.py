import sqlite3

def init_db():
    conn = sqlite3.connect("keys.db")
    cursor = conn.cursor()
    
    # Create the keys table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS keys (
            key TEXT PRIMARY KEY,
            tier TEXT NOT NULL,
            expires TEXT NOT NULL,
            used INTEGER DEFAULT 0,
            hwid TEXT DEFAULT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Run migration to add hwid column if the database already existed without it
    try:
        cursor.execute("ALTER TABLE keys ADD COLUMN hwid TEXT DEFAULT NULL")
        conn.commit()
        print("[INFO] Migrated database to add hwid column.")
    except sqlite3.OperationalError:
        pass # column already exists
    
    # Print database status
    cursor.execute("SELECT COUNT(*) FROM keys")
    count = cursor.fetchone()[0]
    print(f"[INFO] Database initialized. Current total keys: {count}")
        
    conn.close()

if __name__ == "__main__":
    init_db()
