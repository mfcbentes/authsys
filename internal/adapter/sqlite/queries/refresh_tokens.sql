-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at, created_at)
VALUES (?, ?, ?, ?, ?)
RETURNING id;

-- name: GetRefreshTokenByHash :one
SELECT id, user_id, family_id, token_hash, expires_at, created_at, revoked_at
FROM refresh_tokens
WHERE token_hash = ?;

-- name: RevokeRefreshToken :execrows
UPDATE refresh_tokens
SET revoked_at = ?
WHERE id = ? AND revoked_at IS NULL;

-- name: RevokeRefreshTokenFamily :exec
UPDATE refresh_tokens
SET revoked_at = ?
WHERE family_id = ? AND revoked_at IS NULL;

-- name: DeleteRefreshTokensByUser :exec
DELETE FROM refresh_tokens WHERE user_id = ?;

-- name: DeleteExpiredRefreshTokens :execrows
DELETE FROM refresh_tokens WHERE expires_at < ?;
