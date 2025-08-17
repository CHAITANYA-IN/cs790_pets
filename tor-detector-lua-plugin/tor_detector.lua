local tor_detector = Proto("Tor", "Tor Traffic Detector")

-- Custom Tree Fields
local tor_detected_f = ProtoField.string("tor.detected", "Tor Detected", "Is Tor-client related packet?")
local tor_reason_f = ProtoField.string("tor.reason", "Reason", "Why potentially Tor-client-related packet")
local tor_sni_f = ProtoField.string("tor.sni", "SNI", "Randomized Host")
local tor_src_ip_f = ProtoField.string("tor.src_ip", "Source IP")
local tor_dst_ip_f = ProtoField.string("tor.dst_ip", "Destination IP")
local tor_src_port_f = ProtoField.string("tor.src_port", "Source Port")
local tor_dst_port_f = ProtoField.string("tor.dst_port", "Destination Port")
local tor_tls_fingerprint_f = ProtoField.string("tor.tls_fingerprint", "TLS JA3 Fingerprint")


tor_detector.fields = {tor_detected_f, tor_reason_f, tor_sni_f, tor_src_ip_f, tor_dst_ip_f, tor_src_port_f, tor_dst_port_f, tor_tls_fingerprint_f}

-- Existing Fields
local ip_src_f = Field.new("ip.src")
local ip_dst_f = Field.new("ip.dst")

local tcp_srcport_f = Field.new("tcp.srcport")
local tcp_dstport_f = Field.new("tcp.dstport")

local tls_record_length_f = Field.new("tls.record.length")
local tls_handshake_type_f = Field.new("tls.handshake.type")
local tls_handshake_ja3_f = Field.new("tls.handshake.ja3")
local tls_extensions_f = Field.new("tls.handshake.extension.type")
local tls_sni_f = Field.new("tls.handshake.extensions_server_name")

-- Constants
local tor_ja3_fingerprint_hash = "140e0f0cad708278ade0984528fe8493"
local tor_tls_hello_length = 512

-- Variable Data
local blacklisted_tor_node_ports = {
	9000, 9001, 9002, 9003, 9004, 9005,
	4080,
	9150, 9151, 9152, 9153, 9154, 9155,
	9333,
}
local blacklisted_tor_node_ips = {}

-- Helper Functions
local function is_tls_hello_record_length_tor_like(tls_hello_length)
	return tls_hello_length == tor_tls_hello_length
end

local function is_ja3_hash_same_as_tor_ja3_hash(ja3)
	return (tor_ja3_fingerprint_hash == ja3)
end

local function is_blacklisted_port(port)
	for _, blacklisted_tor_node_port in pairs(blacklisted_tor_node_ports) do
		if port == blacklisted_tor_node_port then
			return true
		end
	end
	return false
end

local function is_blacklisted_ip(ip)
	for _, blacklisted_tor_node_ip in pairs(blacklisted_tor_node_ips) do
		if ip == blacklisted_tor_node_ip then
			return true
		end
	end
	return false
end

local function is_loopback(ip)
    return ip == "127.0.0.1" or ip == "::1"
end

-- local function is_local_interface(ip)
--     return ip == "10.0.2.15" or is_loopback(ip)
-- end

-- local function has_sct(extensions)
-- 	for _, ext in ipairs(extensions) do
-- 		if ext.value == 18 then
-- 			return true
-- 		end
-- 	end
-- 	return false
-- end

-- local function is_randomized_sni(sni)
-- 	return false
-- end

function tor_detector.dissector(tvbuf, pktinfo, root)
	local tor_flag = false
    local detection_reason = ""

	local ip_src = ip_src_f()
    local ip_dst = ip_dst_f()

    local src_port = tcp_srcport_f()
    local dst_port = tcp_dstport_f()

	local tls_record_length = tls_record_length_f()
	local tls_handshake_type = tls_handshake_type_f()
	local tls_handshake_ja3 = tls_handshake_ja3_f()
	local tls_sni = tls_sni_f()

	tor_subtree = root:add(tor_detector, "Tor Analysis | The Evil Eye")

	-- TLS Handshake of Localhost to Localhost:9150 using Self Signed Certificate
	if ip_src and ip_dst then
		local src_ip = tostring(ip_src)
		local dst_ip = tostring(ip_dst)
		tor_subtree:add(tor_src_ip_f, src_ip)
		tor_subtree:add(tor_dst_ip_f, dst_ip)
		if src_port and dst_port then
			tor_subtree:add(tor_src_port_f, src_port.value)
			tor_subtree:add(tor_dst_port_f, dst_port.value)
			if is_blacklisted_ip(src_ip) then
				tor_flag = true
				detection_reason = "[Loopback] Blacklisted Source IP"
			elseif is_blacklisted_ip(dst_ip) then
				tor_flag = true
				detection_reason = "[Loopback] Blacklisted Destination IP"
			elseif not tor_flag and is_loopback(src_ip) and is_loopback(dst_ip) then
				if is_blacklisted_port(dst_port.value) then
					tor_flag = true
					detection_reason = "[Loopback] Blacklisted " .. tostring(dst_port.value)
				elseif is_blacklisted_port(src_port.value) then
					tor_flag = true
					detection_reason = "[Loopback] Blacklisted " .. tostring(src_port.value)
					-- elseif tls_handshake_type == 1 and tls_extensions then
					-- 	local extensions = {tls_extensions_f()}
					-- 	if not has_sct(extensions) then
					-- 		tor_flag = true
					-- 		detection_reason = detection_reason .. " (No SCT)"
					-- 	end
				end
			elseif not tor_flag and src_port and dst_port then
				tor_subtree:add(tor_src_port_f, src_port.value)
				tor_subtree:add(tor_dst_port_f, dst_port.value)
				if
					tls_handshake_type and tls_handshake_type.value == 1
					and tls_handshake_ja3 and is_ja3_hash_same_as_tor_ja3_hash(tostring(tls_handshake_ja3))
					and tls_record_length and is_tls_hello_record_length_tor_like(tls_record_length.value) then
					-- and tls_sni and is_randomized_sni(tls_sni) then
					tor_flag = true
					detection_reason = "TLS Handshake Initiated [Client Hello] with Entry/Middle Node"

					table.insert(blacklisted_tor_node_ips, dst_ip)

					tor_subtree:add(tor_tls_fingerprint_f, tostring(tls_handshake_ja3))
					if tls_sni then
						tor_subtree:add(tor_sni_f, tls_sni)
					end
				end
			end
		end
	end

	tor_subtree:add(tor_detected_f, tor_flag and "Tor!" or "")
	tor_subtree:add(tor_reason_f, detection_reason)
end

register_postdissector(tor_detector)
