-- Destructive: revokes access in online mode and invalidates all refresh tokens.
DROP TABLE jwt_refresh_tokens;
DROP TABLE jwt_sessions;
