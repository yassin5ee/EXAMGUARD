BEGIN;

CREATE INDEX exam_copies_recipient ON examguard.exam_copies (tenant, recipient);

COMMIT;
