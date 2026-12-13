-- Scanner imports were stored as pending findings until prove_goal stopped
-- taking an unreproduced match as proof of a goal. Mark the ones already in a
-- database, on the row and on the node prove_goal reads, so a finding imported
-- before that change is refused like a new one. A finding an agent reported
-- keeps its status; only scanner imports move.
UPDATE findings
   SET status = 'lead'
 WHERE status = 'pending'
   AND merged_into IS NULL
   AND NOT dismissed
   AND worker LIKE 'scanner:%';

UPDATE exploration_nodes n
   SET payload = jsonb_set(n.payload, '{status}', to_jsonb('lead'::text))
  FROM findings f
 WHERE f.node_id = n.id
   AND f.worker LIKE 'scanner:%'
   AND f.status = 'lead';
