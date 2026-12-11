-- name: CreateUser :one
INSERT INTO users (full_name, person_code, username, email, password_hash)
VALUES (?, ?, ?, ?, ?)
RETURNING id;

-- name: GetUserByUsername :one
SELECT id, full_name, person_code, username, email, password_hash
FROM users
WHERE username = ?;

-- name: GetUserByID :one
SELECT id, full_name, person_code, username, email, password_hash
FROM users
WHERE id = ?;