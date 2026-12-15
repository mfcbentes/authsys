-- name: UpsertFeature :exec
INSERT INTO features (code, name) VALUES (?, ?)
ON CONFLICT (code) DO UPDATE SET name = excluded.name;

-- name: ListFeatures :many
SELECT id, code, name FROM features ORDER BY code;

-- name: CreateProfile :one
INSERT INTO profiles (name, name_key, is_system, created_at)
VALUES (?, ?, ?, ?)
RETURNING id;

-- name: GetProfileByID :one
SELECT id, name, name_key, is_system, active, created_at FROM profiles WHERE id = ?;

-- name: GetSystemProfile :one
SELECT id, name, name_key, is_system, active, created_at FROM profiles WHERE is_system = 1;

-- name: ListProfiles :many
SELECT id, name, name_key, is_system, active, created_at FROM profiles ORDER BY name_key;

-- name: SetProfileActive :execrows
UPDATE profiles SET active = ? WHERE id = ?;

-- name: ListProfileFeatures :many
SELECT f.id, f.code, f.name
FROM features f
JOIN profile_features pf ON pf.feature_id = f.id
WHERE pf.profile_id = ?
ORDER BY f.code;

-- name: ClearProfileFeatures :exec
DELETE FROM profile_features WHERE profile_id = ?;

-- name: AddProfileFeature :exec
INSERT INTO profile_features (profile_id, feature_id) VALUES (?, ?)
ON CONFLICT (profile_id, feature_id) DO NOTHING;

-- name: ListUserProfiles :many
SELECT p.id, p.name, p.name_key, p.is_system, p.active, p.created_at, up.is_default
FROM user_profiles up
JOIN profiles p ON p.id = up.profile_id
WHERE up.user_id = ?
ORDER BY p.name_key;

-- name: ClearUserProfiles :exec
DELETE FROM user_profiles WHERE user_id = ?;

-- name: AddUserProfile :exec
INSERT INTO user_profiles (user_id, profile_id, is_default) VALUES (?, ?, ?);

-- name: CountActiveAdmins :one
SELECT COUNT(DISTINCT u.id)
FROM users u
JOIN user_profiles up ON up.user_id = u.id
JOIN profiles p ON p.id = up.profile_id
WHERE u.active = 1 AND p.is_system = 1;

-- name: DeleteProfile :execrows
DELETE FROM profiles WHERE id = ?;
