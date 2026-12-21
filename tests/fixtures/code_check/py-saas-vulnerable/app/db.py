import os

import psycopg

DSN = os.environ["DATABASE_URL"]


def execute(sql: str, params: tuple = ()):
    with psycopg.connect(DSN) as conn:
        conn.execute(sql, params)
