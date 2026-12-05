package flow

// appProtoTCP and appProtoUDP name the service usually found on a port. The
// name is a hint derived from the port number alone: nothing was decoded.
// Consumers must rank it below a protocol identified by inspection (every
// conversation with source FLOW carries such a hint, never more).
var appProtoTCP = map[uint16]string{
	// Industrial.
	102:   "s7comm", // ISO-TSAP, used by Siemens S7 and IEC 61850 MMS
	502:   "modbus",
	802:   "modbus", // Modbus/TCP security
	1911:  "fox",    // Niagara Fox
	2222:  "ethernet-ip",
	2404:  "iec-104",
	4840:  "opc-ua",
	4843:  "opc-ua",
	9600:  "omron-fins",
	18245: "ge-srtp",
	20000: "dnp3",
	34962: "profinet",
	34963: "profinet",
	34964: "profinet",
	44818: "ethernet-ip",
	47808: "bacnet",
	1883:  "mqtt",
	8883:  "mqtt",
	5094:  "hart-ip",
	1962:  "pcworx",
	789:   "crimson",
	// IT.
	20:    "ftp-data",
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	88:    "kerberos",
	110:   "pop3",
	111:   "rpcbind",
	135:   "msrpc",
	139:   "netbios-ssn",
	143:   "imap",
	179:   "bgp",
	389:   "ldap",
	443:   "https",
	445:   "smb",
	465:   "smtps",
	514:   "syslog",
	515:   "lpd",
	587:   "smtp",
	631:   "ipp",
	636:   "ldaps",
	873:   "rsync",
	993:   "imaps",
	995:   "pop3s",
	1433:  "mssql",
	1521:  "oracle",
	2049:  "nfs",
	3128:  "http-proxy",
	3268:  "ldap-gc",
	3306:  "mysql",
	3389:  "rdp",
	5432:  "postgresql",
	5672:  "amqp",
	5900:  "vnc",
	5985:  "winrm",
	5986:  "winrm",
	6379:  "redis",
	8080:  "http-alt",
	8443:  "https-alt",
	9100:  "jetdirect",
	9200:  "elasticsearch",
	27017: "mongodb",
}

var appProtoUDP = map[uint16]string{
	// Industrial.
	502:   "modbus",
	2222:  "ethernet-ip", // implicit (I/O) messaging
	4840:  "opc-ua",
	9600:  "omron-fins",
	20000: "dnp3",
	34962: "profinet",
	34963: "profinet",
	34964: "profinet", // PROFINET context manager (DCE/RPC)
	44818: "ethernet-ip",
	47808: "bacnet",
	5094:  "hart-ip",
	// IT.
	53:    "dns",
	67:    "dhcp",
	68:    "dhcp",
	69:    "tftp",
	88:    "kerberos",
	123:   "ntp",
	137:   "netbios-ns",
	138:   "netbios-dgm",
	161:   "snmp",
	162:   "snmp-trap",
	319:   "ptp",
	320:   "ptp",
	443:   "quic",
	500:   "isakmp",
	514:   "syslog",
	520:   "rip",
	1194:  "openvpn",
	1812:  "radius",
	1813:  "radius",
	1900:  "ssdp",
	2055:  "netflow",
	3702:  "ws-discovery",
	4500:  "ipsec-nat-t",
	4789:  "vxlan",
	5353:  "mdns",
	5355:  "llmnr",
	6343:  "sflow",
	51820: "wireguard",
}

// protoNames names IP protocols other than TCP and UDP.
var protoNames = map[uint8]string{
	protoICMP:   "icmp",
	2:           "igmp",
	41:          "ipv6-in-ip",
	47:          "gre",
	50:          "esp",
	51:          "ah",
	protoICMPv6: "icmpv6",
	89:          "ospf",
	103:         "pim",
	112:         "vrrp",
	132:         "sctp",
}

// portScore ranks how likely a port is the service side of a conversation.
// Higher wins.
func portScore(proto uint8, port uint16) int {
	if port == 0 {
		return 0
	}
	table := appProtoTCP
	if proto == protoUDP {
		table = appProtoUDP
	}
	switch _, known := table[port]; {
	case known:
		return 4
	case port < 1024:
		return 3
	case port < 32768: // registered ports, below every common ephemeral range
		return 2
	default:
		return 1
	}
}

// AppProto returns the hint for a transport protocol and service port.
func AppProto(proto uint8, port uint16) string {
	switch proto {
	case protoTCP:
		return appProtoTCP[port]
	case protoUDP:
		return appProtoUDP[port]
	}
	return protoNames[proto]
}
