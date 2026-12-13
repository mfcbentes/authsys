-- name: CreateUser :one
INSERT INTO users (full_name, person_code, username, email, password_hash)
VALUES (?, ?, ?, ?, ?)
RETURNING id;

-- name: GetUserByUsername :one
SELECT id, full_name, person_code, username, email, password_hash, active
FROM users
WHERE username = ?;

-- name: GetUserByID :one
SELECT id, full_name, person_code, username, email, password_hash, active
FROM users
WHERE id = ?;

-- name: SetUserActive :execrows
UPDATE users SET active = ? WHERE id = ?;

-- name: UpdateUserPasswordHash :execrows
UPDATE users SET password_hash = ? WHERE id = ?;
