-- Optional section of Project 10: a second incident whose first alert is misleading and whose proxy log writes times without a zone.
INSERT INTO ir_record (incident) VALUES ('INC-2') ON CONFLICT DO NOTHING;
