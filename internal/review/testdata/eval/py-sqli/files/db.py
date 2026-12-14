def find_user(cur, uid):
    cur.execute(f"SELECT id, name FROM users WHERE id = {uid}")
    return cur.fetchone()
