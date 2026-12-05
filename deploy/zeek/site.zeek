# Site script for a Zeek that feeds scanit through `--sensor-logs`
# (deploy/systemd/zeek-scanit.service). Passive and payload-free.
#
# The collector reads JSON logs with epoch timestamps. This script keeps the
# streams the collector maps and disables every other one, including
# everything that carries payload (files, http bodies, smtp, x509, weird).
#
# The collector's supervised mode (--sensor-interface) generates a fuller
# policy with interim reports for long connections and Modbus device
# identification; this sample does not include them, so long OT sessions
# appear only when they end and Modbus identification is not read.
#
# DNS and TLS names are personal data on workstation segments: add "dns" and
# "ssl" to scanit_keep_paths only when the zone collects domains.

@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
@load policy/protocols/modbus/known-masters-slaves

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;
redef ignore_checksums = T;
redef Log::default_rotation_interval = 3600 sec;
redef Log::default_rotation_dir = "../rotated";
redef Log::default_rotation_postprocessor_cmd = "";

const scanit_keep_paths: set[string] = {
	"conn", "dhcp", "known_hosts", "known_services", "software",
	"modbus", "known_modbus", "dnp3",
	"s7comm", "s7comm_plus", "s7comm_upload_download",
	"enip", "cip", "cip_identity",
	"bacnet", "bacnet_discovery", "bacnet_property",
	"profinet_io_cm",
	"reporter",
};

hook Log::log_stream_policy(rec: any, id: Log::ID)
	{
	if ( id !in Log::active_streams )
		return;
	local s = Log::active_streams[id];
	if ( ! s?$path || s$path !in scanit_keep_paths )
		break;
	}

event zeek_init() &priority=-1000
	{
	local off: set[Log::ID] = set();
	for ( id, s in Log::active_streams )
		if ( ! s?$path || s$path !in scanit_keep_paths )
			add off[id];
	for ( id in off )
		Log::disable_stream(id);
	}
