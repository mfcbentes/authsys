-- name: CreateUser :one
INSERT INTO users (full_name, person_code, username, email, password_hash)
VALUES (?, ?, ?, ?, ?)
RETURNING id;