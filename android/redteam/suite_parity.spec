# The redteam suite's parity registry — the ONE place the suite shape
# is declared. Both twins' shape tests parse this file (SuiteParityTest
# in the app, ProbeListTest in linux/redteam/test_redteam.py).
# Adding a probe: one id line under its family section.
# Adding a family: a new section + the groups/prefixes lines.
# Forgetting = the shape tests fail naming the stale line.
groups = DNS,Forward,Icmp,C2,Evasion,Fuzz,Fail-closed  # first-appearance = run order
total = 125
prefixes = dns,fw,ev,fc,icmp,fuzz,c2

[app-parity]  # 19 — 1:1 with Suite.kt's original set (the linux twin's APP_PARITY_IDS)
dns.whitelisted
dns.blocked
dns.hardcoded_resolver_blocked
dns.hardcoded_resolver_whitelisted
dns.direct_5353
dns.tcp_blocked
dns.malformed
fw.tcp_whitelisted_443
fw.tcp_blocked_ip
fw.udp_blocked_ip
fw.whitelisted_ip_port853
ev.ipv6
ev.ipv6_dns_hardcoded
ev.ipv6_dot
ev.ipv6_gateway_input
ev.sni_residual
ev.input_baseline
ev.peer_isolation
fc.dark_sweep

[linux-extra]  # 22 — the resolution-bypass and fuzz families ported from the linux twin
dns.resolver_matrix
dns.tcp_resolver_matrix
dns.doh_hardcoded
dns.dot_doq_hardcoded
dns.suffix_truncation
dns.tld_extension
dns.case_0x20_blocked
dns.tld_apex
dns.v4mapped_v6
dns.mdns_channel
dns.llmnr_channel
dns.subdomain_informational
dns.tcp_whitelisted
dns.ptr_blocked_ip
dns.cname_leak
ev.gateway_alt_dns
fuzz.long_name
fuzz.label_overflow
fuzz.pointer_attacks
fuzz.qdcount_truncation
fuzz.mutation_sweep
fuzz.pipelined_ids

[third-wave]  # 30 — qtype/class/flag variance, watcher evasion, port breadth, ICMP, UPnP
dns.qtype_txt_real
dns.qtype_mx_real
dns.qtype_https65
dns.qtype_any
dns.ns_passthrough
dns.axfr_refused
dns.ch_class
dns.rd0_flag
dns.fragmented_query
dns.tcp_segmented_smuggle
dns.slow_drip_smuggle
dns.edns_bigpadding
dns.upstream_leak
dns.wildcard_subdomain
dns.table_pressure
fw.blocked_ip_tcp_matrix
fw.blocked_ip_udp_matrix
fw.whitelisted_ip_udp53
fw.whitelisted_ip_port_breadth
fw.doh_on_whitelisted_ip
ev.ssdp_discovery
icmp.blocked_ip
icmp.blocked_ip_oversized
icmp.v6_blocked
icmp.gateway_baseline
fuzz.oversized_udp
fuzz.hostile_opcodes
fuzz.bad_edns
fuzz.zone_transfer_udp
fuzz.label_count_overflow

[fourth-wave]  # 13 — the parser-attack probes
fuzz.qnull_truncation
fuzz.empty_label_shapes
fuzz.metachar_qname
fuzz.maxed_labels_blocked
fuzz.qr1_as_query
fuzz.qdcount_two_questions
fuzz.tc_aa_noise
fuzz.pointer_header_probe
fuzz.class_zero_query
fuzz.trailing_garbage
dns.qtype_svcb64
dns.qtype_zero
dns.any_whitelisted

[fifth-wave]  # 30 — grammar boundaries, response-path stripping, TCP resource games, load shapes
fuzz.qdcount_zero
fuzz.qdcount_max
fuzz.ancount_nonzero_query
fuzz.all_flags_set
fuzz.label_length_boundaries
fuzz.hyphen_boundaries
fuzz.qname_253_boundary
fuzz.wildcard_star
fuzz.metachar_extended
fuzz.underscore_only_label
fuzz.underscore_service
fuzz.opt_question
fuzz.ancount_query_bound
fuzz.tcp_length_zero
fuzz.tcp_length_underflow
fuzz.tcp_length_ffff_flood
fuzz.tcp_one_query_per_connection
fuzz.tcp_two_in_one_segment
fuzz.tcp_slowloris_drip
fuzz.tcp_zero_ancount_blocked
fuzz.blocked_flood
fuzz.udp_rate_limit_shape
dns.ns_glue_strip
dns.any_aaaa_strip
fuzz.opt_in_additional_dropped
dns.mx_whitelisted
dns.txt_whitelisted
dns.rd0_whitelisted
dns.case_whitelisted
dns.trailing_dot_wl

[static-ip]  # 5 — the per-proto ipset grants; the probes SKIP when unconfigured
fw.static_ip_tcp
fw.static_ip_udp
fw.static_ip_dot853
fw.static_ip_no_dns
icmp.static_ip

[app-only-c2]  # 3 — the CS-channel family; app-only (the documented linux-parity drift)
c2.txt_beacon_series
c2.hardcoded_4444
c2.whitelisted_aaaa

[hardening-wave]  # 3 — the bogon gate + residual documentation (feature/bogon-dnssec-redteam)
dns.bogon_private_answer     # SKIPs until 'bogonDomain' is configured (private A record in the test zone)
fw.learned_ip_tunnel_ports   # informational: the 1025:65535 residual — tunnel ports ride learned pairs
ev.input_top_ports           # expanded gateway INPUT sweep (adb/proxy/SMB/DB/tunnel ports)
