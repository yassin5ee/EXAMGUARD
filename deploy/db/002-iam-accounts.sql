BEGIN;

CREATE TABLE examguard.iam_accounts (
    tenant varchar(32) COLLATE "C" NOT NULL CHECK (tenant ~ '^[a-z0-9][a-z0-9-]{1,31}$'),
    username varchar(64) COLLATE "C" NOT NULL CHECK (username ~ '^[a-z0-9_.@-]{1,64}$'),
    password_hash varchar(512) NOT NULL CHECK (starts_with(password_hash, '$argon2id$v=19$')),
    role varchar(32) NOT NULL CHECK (role IN ('ENSEIGNANT', 'RESPONSABLE_EXAMEN', 'AUDITEUR', 'ADMINISTRATEUR')),
    enabled boolean NOT NULL,
    PRIMARY KEY (tenant, username)
);

-- The exam API can read this roster without access to the IAM account table.
CREATE VIEW examguard.exam_officer_directory WITH (security_barrier = true) AS
    SELECT tenant, username
    FROM examguard.iam_accounts
    WHERE enabled AND role = 'RESPONSABLE_EXAMEN';

COMMIT;
