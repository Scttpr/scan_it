// Package sensor is the passive OT sensor: it drives Zeek and turns its JSON
// logs into observations. The collector never parses packets itself.
//
// # Three ways in
//
//   - Live capture (`run --sensor-interface <if>`): the collector supervises
//     one Zeek process on a capture interface, with a site policy it
//     generates, and follows the logs Zeek writes into the collector's own
//     working directory (<state-dir>/sensor/zeek).
//   - Logs of a Zeek operated by someone else (`run --sensor-logs <dir>`):
//     the directory Zeek writes its current logs into (zeekctl:
//     <prefix>/logs/current). Zeek must write JSON (redef
//     LogAscii::use_json = T); a TSV log is reported and skipped. Nothing in
//     that directory is ever modified or deleted.
//   - A capture file (`import --pcap <file>`, `bundle --pcap <file>`): Zeek
//     runs once with -r in a private temporary directory, the logs are
//     mapped, then the directory is removed. `--zeek-logs <dir>` imports a
//     directory of finished Zeek JSON logs the same way, without running
//     Zeek. This is the offline path for sites with no permanent tap.
//
// # Engine
//
// Zeek is started like nmap: a fixed absolute path resolved once at start
// (--zeek-path, else one PATH lookup), an argument vector built from
// validated values (no shell), a minimal environment (PATH empty, LC_ALL=C,
// and ZEEK_PLUGIN_PATH only when --sensor-zeek-plugin-dir is given), and its
// own working directory (mode 0700). A live Zeek that exits is restarted
// with an exponential backoff (1 s doubling to 5 min, reset after ten
// minutes of uptime); on shutdown it receives an interrupt, gets 15 seconds
// to write its last records, and is killed after that. The collector works
// without Zeek: the sensor paths then fail at start with a message saying
// Zeek is missing, every other mode is unaffected.
//
// # Privileges and the recommended layout
//
// Capturing needs privileges on Zeek, never on the collector, and the
// collector never escalates (no sudo, no setuid, no capability changes).
//
// Production: run Zeek as its own service, with its own capture rights and
// the JSON log setting, and run the collector, unprivileged and fully
// hardened, with --sensor-logs <zeek log directory>. The collector then
// needs only read access to that directory.
//
// --sensor-interface (the collector starts Zeek) is for labs and one-off
// captures. It cannot work under the hardened collector unit (no_new_privs
// makes the kernel ignore file capabilities on the Zeek binary, and an empty
// capability bounding set rules capturing out for every child): the
// collector checks /proc/self/status at start and refuses with this advice
// instead of starting a Zeek that cannot capture. Do not loosen the unit to
// make it work. When Zeek still cannot open the interface its message is
// logged and restarts back off to the maximum interval.
//
// Extra scripts and plugins (--sensor-zeek-load, --sensor-zeek-plugin-dir)
// must be owned by root, with every directory leading to them, and not be
// writable by group or others (a compromised collector must not be able to
// change what Zeek runs). The resolved path is loaded, and the check is
// repeated before every start of Zeek.
//
// # Passive means passive
//
// Nothing is ever transmitted on the capture interface:
//   - Zeek only receives: it is started with -i (libpcap / AF_PACKET in
//     receive mode) and the generated policy loads no script that reacts
//     on the network (no active response, no NetControl, no Broker peering,
//     no cluster, no telemetry listener).
//   - The capture interface must carry no IP address (ot-safety.md), so the
//     host's own IP stack cannot send on it either. The collector checks
//     this at start and refuses an interface that has an address unless
//     --sensor-allow-addressed-interface is given (for a lab).
//   - The collector itself opens no socket on that interface; it only reads
//     files.
//
// # What is written to disk
//
// The policy disables every Zeek log stream except the ones mapped here,
// and everything that would write payload: no file extraction (no
// extract-all-files, Conn::default_extract = F), no full-content files, no
// http.log, files.log, x509.log, smtp.log, weird.log and the like. dns.log
// and ssl.log are only written when --sensor-collect-domains is set. In the
// collector's own working directory rotated logs are deleted as soon as they
// have been read (rotation every 10 minutes), so the disk holds at most a
// few minutes of Zeek logs. Nothing but aggregated observations ever leaves
// the collector.
//
// # Log reader
//
// Logs are followed by polling: a line is consumed only once it is complete
// (ends with a newline), lines longer than 64 KiB are skipped and counted,
// a renamed or replaced file is read to its end before the new one is
// opened, a truncated file is read again from the start, and the position
// in each log is saved in <state-dir>/sensor-offsets.json (with a hash of
// the file's first bytes, so a different file of the same name starts from
// zero; a file rewritten in place under the same name is detected the same
// way). After a crash, lines read since the last save are read again: up
// to one minute of traffic may be counted twice; a clean stop is exact.
// Every string in a log came off the wire and is treated as hostile: it is
// bounded on entry and cleaned again by package hygiene before sending.
//
// # Mapping
//
//   - conn.log, plus the interim records of long connections that the
//     policy writes every 60 seconds (scanit_conn_interim.log; conn.log
//     then only carries the remainder), become ConversationSightings with
//     Zeek's real originator and responder, IP-level bytes and packets both
//     ways, and Zeek's service as app_proto with app_proto_decoded = true.
//     They are aggregated by flow.Aggregator into the same one-minute
//     buckets and bounded memory as flow export (Source ZEEK). Link-layer
//     addresses are attached only for addresses inside
//     --sensor-local-subnets: elsewhere the MAC is a router's.
//   - dns.log (A/AAAA answers) and ssl.log (server name) set dst_domain on
//     conversations and produce ExternalSightings for public addresses, only
//     when both the server policy (Policy.collect_domains) and the local
//     --sensor-collect-domains flag allow it (both default off: domains are
//     a browsing profile; see docs/privacy.md). Offline paths (import,
//     bundle), which have no server policy, follow the local flag alone.
//   - dhcp.log (MAC, assigned address, host name), known_hosts.log,
//     known_services.log and software.log (browser user agents excluded)
//     become DeviceSightings.
//   - Industrial protocols, below. Device facts are accumulated per address
//     and sent when they change (at most once a minute live, once at the
//     end of a capture), never per packet.
//
// LLDP and CDP: Zeek 8 has no LLDP or CDP analyzer (frames without an IP
// header are not logged), so no LinkSightings come from the sensor.
//
// # Industrial protocols
//
// Decoded by Zeek itself (built-in analyzers): Modbus/TCP (modbus.log,
// known_modbus.log, and Read Device Identification responses decoded by the
// generated policy into scanit_modbus_ident.log) and DNP3 (dnp3.log).
// Mapped from the upstream documentation of CISA's ICSNPP packages, which
// must be installed and loaded by the operator (--sensor-zeek-load,
// --sensor-zeek-plugin-dir): S7comm and S7comm-plus (s7comm.log,
// s7comm_plus.log, s7comm_upload_download.log), EtherNet/IP and CIP
// (enip.log, cip.log, cip_identity.log), BACnet (bacnet.log,
// bacnet_discovery.log, bacnet_property.log), PROFINET IO CM
// (profinet_io_cm.log) and the extra Modbus log
// modbus_read_device_identification.log. Logs that carry process values
// (cip_io.log, modbus_detailed.log, the register logs, dnp3_objects.log) are
// disabled by the policy and never read.
//
// Roles come from the side of the connection: the responder of Modbus,
// S7comm, EtherNet/IP is a PLC (device_kind plc, confidence 40; a DNP3
// outstation an RTU, 40), the originator an HMI or SCADA station (hmi, 20),
// raised to an engineering station (35) when it transfers S7 program blocks.
// An identity object read passively (CIP identity) overrides the role
// guess.
//
// # Attribute keys
//
// Keys follow a proto.field scheme. Lists are comma-separated, sorted and
// bounded to 32 entries.
//
//	ot.protocols            industrial protocols seen on the device, in the app_proto vocabulary of the flow port table:
//	                        bacnet, dnp3, ethernet-ip, modbus, opc-ua, profinet, s7comm, s7comm-plus
//	ot.roles                <proto>.server|client (modbus, s7comm, enip, bacnet), opcua.server|client, dnp3.outstation|master,
//	                        profinet.device|controller
//	modbus.unit_ids         unit identifiers addressed on a Modbus server
//	modbus.vendor           Read Device Identification object 0 (VendorName)
//	modbus.product_code     object 1 (ProductCode)
//	modbus.revision         object 2 (MajorMinorRevision)
//	modbus.product_name     object 4 (ProductName)
//	modbus.model_name       object 5 (ModelName)
//	modbus.application_name object 6 (UserApplicationName)
//	enip.vendor_id, enip.vendor, enip.device_type, enip.product_code, enip.product_name, enip.revision, enip.serial
//	                        CIP identity object (List Identity / Get Attributes All)
//	bacnet.device_instance  BACnet device object instance (I-Am)
//	bacnet.vendor           vendor name (I-Am, or the device object's vendor-name property)
//	bacnet.model_name, bacnet.firmware_revision, bacnet.application_software_version
//	                        device object properties read on the wire
//	s7comm.program_transfer_from, s7comm.program_transfer_to
//	                        S7 block upload or download observed between the two
//
// Writes are reported per pair as writes_observed on the conversations of
// the writing client to the server (the former <proto>.writes_from and
// <proto>.writes_to device attributes are no longer sent).
// A write is a request of a writing kind, whatever the answer: Modbus
// function codes 5, 6, 15, 16, 21, 22, 23; DNP3 WRITE, SELECT, OPERATE,
// DIRECT_OPERATE(_NR), COLD_RESTART, WARM_RESTART, INITIALIZE_DATA,
// START_APPL, STOP_APPL; S7 Write Var, PLC Control, PLC Stop, Request
// Download, Download Block; CIP Set_Attribute_*, Set_Member, Insert_Member,
// Remove_Member, Create, Delete, Restore, Apply_Attributes; BACnet
// WriteProperty, WritePropertyMultiple, DeviceCommunicationControl,
// ReinitializeDevice; PROFINET CM Write requests. Never a value, an address or a count.
//
// The well-known keys vendor, model, firmware and device_kind are set from
// identity objects too. Serial numbers read off the wire can be forged by
// anything on the segment: they are sent as attributes (enip.serial) and
// never as identifiers. IDENTIFIER_KIND_SERIAL comes only from SNMP, the
// host agent and operator files.
package sensor
