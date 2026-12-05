# Sensor test data

Recorded Zeek JSON logs, so that the tests run without Zeek. Every log set
was produced by Zeek 8.2.2 (nixpkgs) with the policy this package generates
(`TestGenerateZeekLogs` in `zeekgen_test.go`), except where marked
synthetic. Connection uids are random and differ between runs.

| Directory | Source capture | Origin and licence |
|---|---|---|
| `zeek/modbus_synthetic/` | `modbus_ident_synthetic.pcap` (in this directory) | Synthetic: the capture is written by `pcapgen_test.go` (TEST-NET-1 addresses, made-up vendor strings). Same licence as scanit. Decoded by real Zeek, including the Modbus device identification objects (policy-decoded `scanit_modbus_ident.log`). Generated with MAC logging. |
| `zeek/tls_chrome34/` | `testing/btest/Traces/tls/chrome-34-google.pcap` | Zeek source repository, BSD 3-clause (Copyright (c) 1995-now, The Regents of the University of California, LBNL and ICSI). Generated with domains and MAC logging on. Contains a private client address and a public Google address as recorded in that trace. |
| `zeek/dhcp/` | `testing/btest/Traces/dhcp/dhcp.pcap` | Zeek source repository, BSD 3-clause. |
| `zeek/dnp3_analog_output/` | `testing/btest/Traces/dnp3/dnp3-analog-output-commands.pcap` | Zeek source repository, BSD 3-clause (a generated trace, TEST-NET-1 addresses). |
| `zeek/dns53/` | `testing/btest/Traces/dns53.pcap` | Zeek source repository, BSD 3-clause. Generated with domains on. |
| `zeek/icsnpp_synthetic/` | none | Synthetic, hand-written to the field lists documented in the README files of CISA's ICSNPP packages (icsnpp-s7comm, icsnpp-enip, icsnpp-bacnet, icsnpp-profinet-io-cm, icsnpp-modbus; BSD 3-clause, Battelle Energy Alliance). No ICSNPP package was run: value spellings (for example "Write Var", "read-property-ack") follow the documentation and may differ in detail from real output; the mapper compares names case- and punctuation-insensitively. |
| `zeek/hostile/` | none | Synthetic: malformed and adversarial lines for the robustness tests. |

The pcap files of the Zeek repository themselves are not committed.
