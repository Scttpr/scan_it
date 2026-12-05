-- +goose Up
-- The window sums of the flow list, the map and the ranking read the chosen
-- volumes and whether they are estimates (flow_stats.sampled, 0007) from
-- the index alone.
drop index if exists flow_stats_window_idx;
create index flow_stats_window_idx on flow_stats (granularity, bucket)
    include (conversation_id, bytes_out, bytes_in, packets, flows, sampled);

-- +goose Down
drop index if exists flow_stats_window_idx;
create index flow_stats_window_idx on flow_stats (granularity, bucket)
    include (conversation_id, bytes_out, bytes_in, packets, flows);
