-- +goose Up
CREATE TABLE profiles (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL,
    name_key   TEXT    NOT NULL UNIQUE,
    is_system  INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
    active     INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at INTEGER NOT NULL
);

-- Índice único PARCIAL: só linhas com is_system = 1 entram no índice, então
-- no máximo UMA linha pode ser perfil de sistema.
CREATE UNIQUE INDEX idx_profiles_single_system ON profiles (is_system) WHERE is_system = 1;

CREATE TABLE features (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL
);

CREATE TABLE profile_features (
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    feature_id INTEGER NOT NULL REFERENCES features(id) ON DELETE CASCADE,
    PRIMARY KEY (profile_id, feature_id)
);

CREATE TABLE user_profiles (
    user_id    INTEGER NOT NULL REFERENCES users(id)    ON DELETE CASCADE,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT,
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    PRIMARY KEY (user_id, profile_id)
);

-- No máximo UM perfil padrão por usuário.
CREATE UNIQUE INDEX idx_user_profiles_default ON user_profiles (user_id) WHERE is_default = 1;
CREATE INDEX idx_user_profiles_profile ON user_profiles (profile_id);

-- +goose Down
DROP INDEX IF EXISTS idx_user_profiles_profile;
DROP INDEX IF EXISTS idx_user_profiles_default;
DROP TABLE IF EXISTS user_profiles;
DROP TABLE IF EXISTS profile_features;
DROP TABLE IF EXISTS features;
DROP INDEX IF EXISTS idx_profiles_single_system;
DROP TABLE IF EXISTS profiles;
