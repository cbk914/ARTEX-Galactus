-- Gateway roles are named artex_gateway_<task_id>. Other application roles
-- retain their existing access; table privileges still govern each operation.
-- Gateway roles must not own these tables or have BYPASSRLS.
ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
CREATE POLICY campaign_gateway_tasks ON tasks
    USING (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR id = substring(current_user FROM '^artex_gateway_([1-9][0-9]*)$')::bigint)
    WITH CHECK (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR id = substring(current_user FROM '^artex_gateway_([1-9][0-9]*)$')::bigint);

ALTER TABLE campaign_network_rules ENABLE ROW LEVEL SECURITY;
CREATE POLICY campaign_gateway_rules ON campaign_network_rules
    USING (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR task_id = substring(current_user FROM '^artex_gateway_([1-9][0-9]*)$')::bigint)
    WITH CHECK (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR task_id = substring(current_user FROM '^artex_gateway_([1-9][0-9]*)$')::bigint);

ALTER TABLE campaign_network_rule_revocations ENABLE ROW LEVEL SECURITY;
CREATE POLICY campaign_gateway_revocations ON campaign_network_rule_revocations
    USING (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR EXISTS (SELECT 1 FROM campaign_network_rules r WHERE r.id = rule_id))
    WITH CHECK (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR EXISTS (SELECT 1 FROM campaign_network_rules r WHERE r.id = rule_id));

ALTER TABLE campaign_network_denials ENABLE ROW LEVEL SECURITY;
CREATE POLICY campaign_gateway_denials ON campaign_network_denials
    USING (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR campaign_id = substring(current_user FROM '^artex_gateway_([1-9][0-9]*)$')::bigint)
    WITH CHECK (current_user !~ '^artex_gateway_[1-9][0-9]*$'
        OR campaign_id = substring(current_user FROM '^artex_gateway_([1-9][0-9]*)$')::bigint);
