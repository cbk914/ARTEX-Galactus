-- Retain gateway denials after a task is deleted without storing request data.
-- The gateway must pass only the normalized destination produced by its gate.
CREATE TABLE IF NOT EXISTS campaign_network_denials (
    id BIGSERIAL PRIMARY KEY,
    campaign_id BIGINT NOT NULL CHECK (campaign_id > 0),
    network TEXT NOT NULL CHECK (network IN ('tcp', 'udp', 'invalid')),
    target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 262),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS campaign_network_denials_campaign_idx
    ON campaign_network_denials (campaign_id, id);
