
import sqlite3

DATABASE = "incidents.db"


def initialize_database():

    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            status TEXT NOT NULL DEFAULT 'Pending',
            admin_note TEXT DEFAULT '',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def update_incident(incident_id, status, admin_note=""):

    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO incidents
        (incident_id, status, admin_note, updated_at)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)

        ON CONFLICT(incident_id)
        DO UPDATE SET
            status = excluded.status,
            admin_note = excluded.admin_note,
            updated_at = CURRENT_TIMESTAMP
    """, (incident_id, status, admin_note))

    connection.commit()
    connection.close()


def get_incident(incident_id):

    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT status, admin_note
        FROM incidents
        WHERE incident_id = ?
    """, (incident_id,))

    result = cursor.fetchone()

    connection.close()

    if result:
        return result

    return ("Pending", "")
