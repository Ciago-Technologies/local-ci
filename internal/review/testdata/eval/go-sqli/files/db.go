package db

import (
	"database/sql"
	"fmt"
)

func FindUser(db *sql.DB, id string) (*sql.Row, error) {
	q := fmt.Sprintf("SELECT id, name FROM users WHERE id = %s", id)
	return db.QueryRow(q), nil
}
