#include "subexport_internal.h"

#include <algorithm>
#include <limits>

#include "generator/config/planned_export.h"
#include "generator/config/planned_rules.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"

using namespace subexport;

static bool parseSingBoxBandwidth(std::string value, bool &use_mbps,
                                  int &mbps, std::string &bandwidth) {
  value = trim(value);
  if (parseMbpsValue(value, mbps)) {
    use_mbps = true;
    return mbps > 0;
  }

  const size_t space = value.find(' ');
  if (space == std::string::npos || space == 0 ||
      value.find(' ', space + 1) != std::string::npos)
    return false;
  const std::string amount = value.substr(0, space);
  const std::string unit = value.substr(space + 1);
  static const string_array supported_units = {
      "bps", "Bps", "Kbps", "KBps", "Mbps", "MBps",
      "Gbps", "GBps", "Tbps", "TBps"};
  if (!isNumeric(amount) || amount.empty() || amount == "0" ||
      std::find(supported_units.begin(), supported_units.end(), unit) ==
          supported_units.end())
    return false;
  try {
    if (std::stoull(amount) == 0)
      return false;
  } catch (const std::exception &) {
    return false;
  }
  use_mbps = false;
  bandwidth = value;
  return true;
}

static std::string singBoxHysteria2PortSpec(const Proxy &proxy) {
  string_array ranges;
  for (std::string token : split(hysteria2PortSpec(proxy), ",")) {
    token = trim(token);
    const size_t separator = token.find('-');
    if (separator == std::string::npos)
      token += ":" + token;
    else
      token[separator] = ':';
    ranges.emplace_back(std::move(token));
  }
  return join(ranges, ",");
}

static bool singBoxHysteriaPortSpec(const Proxy &proxy,
                                    std::string &port_spec) {
  string_array ranges;
  for (std::string token : split(proxy.Ports, ",")) {
    token = trim(token);
    if (token.empty())
      return false;
    const size_t separator = token.find('-');
    if (separator == std::string::npos) {
      if (!generatorPortIsValid(token))
        return false;
      token += ":" + token;
    } else {
      if (token.find('-', separator + 1) != std::string::npos ||
          !generatorPortIsValid(token.substr(0, separator)) ||
          !generatorPortIsValid(token.substr(separator + 1)) ||
          std::stoul(token.substr(0, separator)) >
              std::stoul(token.substr(separator + 1)))
        return false;
      token[separator] = ':';
    }
    ranges.emplace_back(std::move(token));
  }
  if (ranges.empty())
    return false;
  port_spec = join(ranges, ",");
  return true;
}

static std::string formatSingBoxInterval(Integer interval) {
  std::string result;
  if (interval >= 3600) {
    result += std::to_string(interval / 3600) + "h";
    interval %= 3600;
  }
  if (interval >= 60) {
    result += std::to_string(interval / 60) + "m";
    interval %= 60;
  }
  if (interval > 0)
    result += std::to_string(interval) + "s";
  return result;
}

static rapidjson::Value
buildSingBoxTransport(const Proxy &proxy,
                      rapidjson::MemoryPoolAllocator<> &allocator) {
  rapidjson::Value transport(rapidjson::kObjectType);
  const std::string transport_type =
      proxy.TransferProtocol == "tcp" && proxy.FakeType == "http"
          ? "http"
          : proxy.TransferProtocol;
  switch (hash_(transport_type)) {
  case "http"_hash: {
    transport.AddMember("type", "http", allocator);
    if (!proxy.Host.empty()) {
      rapidjson::Value hosts(rapidjson::kArrayType);
      hosts.PushBack(rapidjson::StringRef(proxy.Host.c_str()), allocator);
      transport.AddMember("host", hosts, allocator);
    }
    transport.AddMember("path",
                        rapidjson::StringRef(proxy.Path.empty()
                                                 ? "/"
                                                 : proxy.Path.c_str()),
                        allocator);
    break;
  }
  case "ws"_hash: {
    transport.AddMember("type", "ws", allocator);
    if (proxy.Path.empty())
      transport.AddMember("path", "/", allocator);
    else
      transport.AddMember("path", rapidjson::StringRef(proxy.Path.c_str()),
                          allocator);

    rapidjson::Value headers(rapidjson::kObjectType);
    if (!proxy.Host.empty())
      headers.AddMember("Host", rapidjson::StringRef(proxy.Host.c_str()),
                        allocator);
    if (!proxy.Edge.empty())
      headers.AddMember("Edge", rapidjson::StringRef(proxy.Edge.c_str()),
                        allocator);
    transport.AddMember("headers", headers, allocator);
    break;
  }
  case "grpc"_hash: {
    transport.AddMember("type", "grpc", allocator);
    const std::string &service_name = proxy.GRPCServiceName.empty()
                                          ? proxy.Path
                                          : proxy.GRPCServiceName;
    if (!service_name.empty())
      transport.AddMember("service_name",
                          rapidjson::StringRef(service_name.c_str()), allocator);
    break;
  }
  case "httpupgrade"_hash: {
    transport.AddMember("type", "httpupgrade", allocator);
    transport.AddMember("host", rapidjson::StringRef(proxy.Host.c_str()),
                        allocator);
    transport.AddMember("path",
                        rapidjson::StringRef(proxy.Path.empty()
                                                 ? "/"
                                                 : proxy.Path.c_str()),
                        allocator);
    break;
  }
  default:
    break;
  }
  return transport;
}

static bool singBoxTransportSupported(const Proxy &proxy) {
  const std::string &network = proxy.TransferProtocol;
  return network.empty() || network == "tcp" || network == "ws" ||
         network == "http" || network == "grpc" ||
         network == "httpupgrade";
}

static void addSingBoxCommonMembers(
    rapidjson::Value &proxy, const Proxy &x,
    const rapidjson::GenericStringRef<rapidjson::Value::Ch> &type,
    rapidjson::MemoryPoolAllocator<> &allocator) {
  proxy.AddMember("type", type, allocator);
  proxy.AddMember("tag", rapidjson::StringRef(x.Remark.c_str()), allocator);
  proxy.AddMember("server", rapidjson::StringRef(x.Hostname.c_str()),
                  allocator);
  proxy.AddMember("server_port", x.Port, allocator);
}

static rapidjson::Value
stringArrayToJsonArray(const std::string &array, const std::string &delimiter,
                       rapidjson::MemoryPoolAllocator<> &allocator) {
  rapidjson::Value result(rapidjson::kArrayType);
  string_array vArray = split(array, delimiter);
  for (const auto &x : vArray)
    result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
  return result;
}

static rapidjson::Value
vectorToJsonArray(const std::vector<std::string> &array,
                  rapidjson::MemoryPoolAllocator<> &allocator) {
  rapidjson::Value result(rapidjson::kArrayType);
  for (const auto &x : array)
    result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
  return result;
}

static void addSingBoxAlpn(rapidjson::Value &tls, const Proxy &proxy,
                           rapidjson::MemoryPoolAllocator<> &allocator) {
  if (!proxy.AlpnList.empty())
    tls.AddMember("alpn", vectorToJsonArray(proxy.AlpnList, allocator), allocator);
  else if (!proxy.Alpn.empty())
    tls.AddMember("alpn", stringArrayToJsonArray(proxy.Alpn, ",", allocator),
                  allocator);
}

static rapidjson::Value wireGuardIntegerArray(
    const std::string &values, rapidjson::MemoryPoolAllocator<> &allocator) {
  rapidjson::Value result(rapidjson::kArrayType);
  for (const std::string &value : split(replaceAllDistinct(values, "/", ","), ",")) {
    const std::string item = trim(value);
    if (!item.empty())
      result.PushBack(to_int(item, 0), allocator);
  }
  return result;
}

static rapidjson::Value buildSingBoxWireGuardPeer(
    const WireGuardPeer &peer, bool endpoint_schema,
    rapidjson::MemoryPoolAllocator<> &allocator) {
  rapidjson::Value result(rapidjson::kObjectType);
  result.AddMember(rapidjson::Value(endpoint_schema ? "address" : "server", allocator),
                   rapidjson::Value(peer.Hostname.c_str(), allocator), allocator);
  if (endpoint_schema)
    result.AddMember("port", peer.Port, allocator);
  else
    result.AddMember("server_port", peer.Port, allocator);
  result.AddMember("public_key", rapidjson::Value(peer.PublicKey.c_str(), allocator), allocator);
  if (!peer.PreSharedKey.empty())
    result.AddMember("pre_shared_key",
                     rapidjson::Value(peer.PreSharedKey.c_str(), allocator), allocator);
  if (!peer.AllowedIPs.empty())
    result.AddMember("allowed_ips",
                     stringArrayToJsonArray(peer.AllowedIPs, ",", allocator), allocator);
  if (!peer.Reserved.empty())
    result.AddMember("reserved", wireGuardIntegerArray(peer.Reserved, allocator), allocator);
  if (endpoint_schema && peer.KeepAlive > 0) {
    result.AddMember("persistent_keepalive_interval",
                     peer.KeepAlive, allocator);
  }
  return result;
}

static void addSingBoxWireGuard(
    rapidjson::Value &proxy, const Proxy &x,
    const std::vector<WireGuardPeer> &structured_peers, bool wireguard_endpoint,
    rapidjson::MemoryPoolAllocator<> &allocator) {
  rapidjson::Value addresses(rapidjson::kArrayType);
  for (const std::string &address : wireGuardLocalAddresses(x)) {
    const std::string prefixed = wireGuardAddressWithDefaultPrefix(address);
    addresses.PushBack(rapidjson::Value(prefixed.c_str(), allocator), allocator);
  }
  rapidjson::Value peers(rapidjson::kArrayType);
  for (const WireGuardPeer &peer : structured_peers)
    peers.PushBack(
        buildSingBoxWireGuardPeer(peer, wireguard_endpoint, allocator), allocator);
  proxy.AddMember("type", "wireguard", allocator);
  proxy.AddMember("tag", rapidjson::Value(x.Remark.c_str(), allocator),
                  allocator);
  if (wireguard_endpoint) {
    if (!x.WireGuardSystem.is_undef())
      proxy.AddMember("system", x.WireGuardSystem.get(), allocator);
    if (!x.WireGuardInterfaceName.empty())
      proxy.AddMember("name",
                      rapidjson::Value(x.WireGuardInterfaceName.c_str(),
                                       allocator),
                      allocator);
    if (x.Mtu > 0)
      proxy.AddMember("mtu", x.Mtu, allocator);
    proxy.AddMember("address", addresses, allocator);
    proxy.AddMember("private_key",
                    rapidjson::Value(x.PrivateKey.c_str(), allocator), allocator);
    if (x.WireGuardListenPort > 0)
      proxy.AddMember("listen_port", x.WireGuardListenPort, allocator);
    proxy.AddMember("peers", peers, allocator);
    if (x.WireGuardWorkers > 0)
      proxy.AddMember("workers", x.WireGuardWorkers, allocator);
    return;
  }

  proxy.AddMember("local_address", addresses, allocator);
  proxy.AddMember("private_key",
                  rapidjson::Value(x.PrivateKey.c_str(), allocator), allocator);
  proxy.AddMember("peers", peers, allocator);
  if (!x.WireGuardSystem.is_undef())
    proxy.AddMember("system_interface", x.WireGuardSystem.get(), allocator);
  if (!x.WireGuardInterfaceName.empty())
    proxy.AddMember("interface_name",
                    rapidjson::Value(x.WireGuardInterfaceName.c_str(),
                                     allocator),
                    allocator);
  if (x.WireGuardWorkers > 0)
    proxy.AddMember("workers", x.WireGuardWorkers, allocator);
  if (x.Mtu > 0)
    proxy.AddMember("mtu", x.Mtu, allocator);
}

static bool addSingBoxHysteria(rapidjson::Value &proxy, const Proxy &x,
                                tribool scv,
                                rapidjson::MemoryPoolAllocator<> &allocator) {
  bool up_uses_mbps = false, down_uses_mbps = false;
  int up_mbps = 0, down_mbps = 0;
  std::string up_bandwidth, down_bandwidth, port_spec;
  if (!parseSingBoxBandwidth(x.UpMbps, up_uses_mbps, up_mbps,
                             up_bandwidth) ||
      !parseSingBoxBandwidth(x.DownMbps, down_uses_mbps, down_mbps,
                             down_bandwidth))
    return false;
  if ((!x.FakeType.empty() && x.FakeType != "udp") ||
      (!x.TransferProtocol.empty() && x.TransferProtocol != "tcp" &&
       x.TransferProtocol != "udp"))
    return false;
  if (!x.HysteriaHopInterval.empty() &&
      !regMatch(x.HysteriaHopInterval,
                R"(^([1-9][0-9]*(?:ns|us|ms|s|m|h))+$)"))
    return false;
  if ((x.Ports.empty() && x.Port == 0) ||
      (!x.Ports.empty() && !singBoxHysteriaPortSpec(x, port_spec)))
    return false;
  addSingBoxCommonMembers(proxy, x, "hysteria", allocator);
  if (!x.Ports.empty()) {
    proxy.RemoveMember("server_port");
    auto server_ports = stringArrayToJsonArray(port_spec, ",", allocator);
    proxy.AddMember("server_ports", server_ports, allocator);
  }
  if (!x.HysteriaHopInterval.empty())
    proxy.AddMember(
        "hop_interval",
        rapidjson::StringRef(x.HysteriaHopInterval.c_str()), allocator);
  if (!x.AuthStr.empty())
    proxy.AddMember("auth_str",
                    rapidjson::StringRef(x.AuthStr.c_str()), allocator);
  else if (!x.Auth.empty())
    proxy.AddMember("auth", rapidjson::StringRef(x.Auth.c_str()),
                    allocator);
  if (up_uses_mbps)
    proxy.AddMember("up_mbps", up_mbps, allocator);
  else
    proxy.AddMember("up",
                    rapidjson::Value(up_bandwidth.c_str(), allocator),
                    allocator);
  if (down_uses_mbps)
    proxy.AddMember("down_mbps", down_mbps, allocator);
  else
    proxy.AddMember("down",
                    rapidjson::Value(down_bandwidth.c_str(), allocator),
                    allocator);
  rapidjson::Value tls(rapidjson::kObjectType);
  tls.AddMember("enabled", true, allocator);
  addSingBoxAlpn(tls, x, allocator);
  if (!x.ServerName.empty())
    tls.AddMember("server_name",
                  rapidjson::StringRef(x.ServerName.c_str()), allocator);
  tls.AddMember("insecure", buildBooleanValue(scv), allocator);
  proxy.AddMember("tls", tls, allocator);
  if (!x.TransferProtocol.empty())
    proxy.AddMember(
        "network", rapidjson::StringRef(x.TransferProtocol.c_str()),
        allocator);
  if (!x.OBFSParam.empty())
    proxy.AddMember("obfs", rapidjson::StringRef(x.OBFSParam.c_str()),
                    allocator);
  return true;
}

static void addSingBoxHysteria2(rapidjson::Value &proxy, const Proxy &x,
                                 tribool scv,
                                 rapidjson::MemoryPoolAllocator<> &allocator) {
  addSingBoxCommonMembers(proxy, x, "hysteria2", allocator);
  proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                  allocator);
  if (!x.Ports.empty()) {
    const std::string port_spec = singBoxHysteria2PortSpec(x);
    proxy.RemoveMember("server_port");
    auto server_ports = stringArrayToJsonArray(port_spec, ",", allocator);
    proxy.AddMember("server_ports", server_ports, allocator);
  }
  if (!x.TLSSecure) {
    rapidjson::Value tls(rapidjson::kObjectType);
    tls.AddMember("enabled", true, allocator);
    if (!x.ServerName.empty())
      tls.AddMember("server_name",
                    rapidjson::StringRef(x.ServerName.c_str()), allocator);
    addSingBoxAlpn(tls, x, allocator);
    if (!x.PublicKey.empty()) {
      tls.AddMember("certificate",
                    rapidjson::StringRef(x.PublicKey.c_str()), allocator);
    }
    tls.AddMember("insecure", buildBooleanValue(scv), allocator);
    proxy.AddMember("tls", tls, allocator);
  }
  int bandwidth = 0;
  if (parseMbpsValue(x.UpMbps, bandwidth))
    proxy.AddMember("up_mbps", bandwidth, allocator);
  if (parseMbpsValue(x.DownMbps, bandwidth))
    proxy.AddMember("down_mbps", bandwidth, allocator);
  if (!x.OBFSParam.empty()) {
    rapidjson::Value obfs(rapidjson::kObjectType);
    obfs.AddMember("type", rapidjson::StringRef(x.OBFSParam.c_str()),
                   allocator);
    if (!x.OBFSPassword.empty()) {
      obfs.AddMember("password",
                     rapidjson::StringRef(x.OBFSPassword.c_str()),
                     allocator);
    }
    proxy.AddMember("obfs", obfs, allocator);
  }
}

static void addSingBoxTuic(rapidjson::Value &proxy, const Proxy &x, tribool scv,
                            rapidjson::MemoryPoolAllocator<> &allocator) {
  addSingBoxCommonMembers(proxy, x, "tuic", allocator);
  proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                  allocator);
  proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()),
                  allocator);
  if (!x.TLSSecure) {
    rapidjson::Value tls(rapidjson::kObjectType);
    tls.AddMember("enabled", true, allocator);
    if (!scv.is_undef()) {
      tls.AddMember("insecure", buildBooleanValue(scv), allocator);
    }
    if (!x.ServerName.empty())
      tls.AddMember("server_name",
                    rapidjson::StringRef(x.ServerName.c_str()), allocator);
    addSingBoxAlpn(tls, x, allocator);
    if (!x.DisableSni.is_undef()) {
      tls.AddMember("disable_sni", buildBooleanValue(x.DisableSni),
                    allocator);
    }
    proxy.AddMember("tls", tls, allocator);
  }
  if (!x.CongestionControl.empty()) {
    proxy.AddMember("congestion_control",
                    rapidjson::StringRef(x.CongestionControl.c_str()),
                    allocator);
  }
  if (!x.UdpRelayMode.empty()) {
    proxy.AddMember("udp_relay_mode",
                    rapidjson::StringRef(x.UdpRelayMode.c_str()),
                    allocator);
  }
  if (!x.ReduceRtt.is_undef()) {
    proxy.AddMember("zero_rtt_handshake", buildBooleanValue(x.ReduceRtt),
                    allocator);
  }
}

static bool addSingBoxSnell(rapidjson::Value &proxy, const Proxy &x,
                             tribool udp_override,
                             rapidjson::MemoryPoolAllocator<> &allocator) {
  if (x.Password.empty() || x.Hostname.empty() || x.Port == 0 ||
      x.SnellUDPPort != 0 || !x.ShadowTLSPassword.empty() ||
      !x.ShadowTLSSNI.empty() || x.ShadowTLSVersion != 0 || !x.Path.empty() ||
      !x.UnderlyingProxy.empty() || !x.TransferProtocol.empty())
    return false;
  if (!x.TLSStr.empty() || x.TLSSecure || !x.PublicKey.empty() ||
      !x.PrivateKey.empty() || !x.PreSharedKey.empty() ||
      !x.ServerName.empty() || !x.SNI.empty() || !x.Fingerprint.empty() ||
      !x.Alpn.empty() || !x.AlpnList.empty())
    return false;
  if (x.SnellUserKey.size() > 255 ||
      (!x.SnellNetwork.empty() && x.SnellNetwork != "tcp" &&
       x.SnellNetwork != "udp"))
    return false;

  const uint16_t output_version = x.SnellVersion == 5 ? 4 : x.SnellVersion;
  if (output_version != 4 && output_version != 6)
    return false;

  if (output_version == 4) {
    if (!x.SnellMode.empty() ||
        (!x.OBFS.empty() && x.OBFS != "none" && x.OBFS != "http") ||
        (!x.Host.empty() && x.OBFS != "http") ||
        !x.OBFSParam.empty())
      return false;
  } else if (x.Password.size() < 12 || x.Password.size() > 255 ||
             !x.OBFS.empty() || !x.OBFSParam.empty() ||
             !x.Host.empty() ||
             (!x.SnellMode.empty() && x.SnellMode != "default" &&
              x.SnellMode != "unshaped" &&
              x.SnellMode != "unsafe-raw")) {
    return false;
  }

  addSingBoxCommonMembers(proxy, x, "snell", allocator);
  proxy.AddMember("version", output_version, allocator);
  proxy.AddMember("psk", rapidjson::StringRef(x.Password.c_str()),
                  allocator);
  if (!x.SnellUserKey.empty())
    proxy.AddMember("userkey",
                    rapidjson::StringRef(x.SnellUserKey.c_str()),
                    allocator);
  if (!x.SnellReuse.is_undef())
    proxy.AddMember("reuse", buildBooleanValue(x.SnellReuse), allocator);

  std::string network;
  if (!udp_override.is_undef())
    network = udp_override ? std::string() : "tcp";
  else if (!x.SnellNetwork.empty())
    network = x.SnellNetwork;
  else if (!x.UDP.is_undef() && !x.UDP)
    network = "tcp";
  if (!network.empty())
    proxy.AddMember("network", rapidjson::Value(network.c_str(), allocator),
                    allocator);

  if (output_version == 4 && x.OBFS == "http") {
    proxy.AddMember("obfs_mode", "http", allocator);
    if (!x.Host.empty())
      proxy.AddMember("obfs_host",
                      rapidjson::StringRef(x.Host.c_str()), allocator);
  }
  if (output_version == 6 && !x.SnellMode.empty())
    proxy.AddMember("mode", rapidjson::StringRef(x.SnellMode.c_str()),
                    allocator);
  return true;
}

static void buildSingBoxOutbounds(std::vector<Proxy> &nodes,
                                  rapidjson::Document &json,
                                  const subscription::ExportPlan &group_plan,
                                  extra_settings &ext) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  const bool collect_group_nodes = !ext.nodelist && !group_plan.entries().empty();
  const bool add_clash_modes =
      !ext.nodelist && effectiveSettings().singBoxAddClashModes;
  const bool wireguard_endpoint = effectiveSettings().singBoxWireGuardEndpoint;
  const bool snell_outbound = effectiveSettings().singBoxSnellOutbound;
  using namespace rapidjson_ext;
  rapidjson::Document::AllocatorType &allocator = json.GetAllocator();
  rapidjson::Value outbounds(rapidjson::kArrayType);
  rapidjson::Value global_outbounds(rapidjson::kArrayType);
  rapidjson::Value endpoints(rapidjson::kArrayType);
  // Endpoint mode appends WireGuard nodes to the template's endpoints.
  // Legacy outbound mode leaves that collection untouched.
  if (wireguard_endpoint && json.IsObject() && json.HasMember("endpoints") &&
      json["endpoints"].IsArray())
    endpoints.CopyFrom(json["endpoints"], allocator);
  GroupNodes nodelist;
  size_t wireguard_nodes_emitted = 0;
  size_t wireguard_peers_emitted = 0;
  size_t snell_nodes_input = 0;
  size_t snell_nodes_emitted = 0;
  size_t snell_v5_normalized = 0;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());

  if (!ext.nodelist) {
    auto direct = buildObject(allocator, "type", "direct", "tag", "DIRECT");
    outbounds.PushBack(direct, allocator);
    // REJECT 和 dns-out 不在这里生成出站。
  }
  if (add_clash_modes)
    global_outbounds.PushBack("DIRECT", allocator);

  // Reserve tags and group membership only after protocol checks succeed.
  // Skipped nodes must neither consume names nor appear in selectors.
  const auto record_node = [&](const Proxy &node) {
    used_remarks.emplace(node.Remark);
    if (collect_group_nodes)
      nodelist.emplace_back(node);
    if (add_clash_modes)
      global_outbounds.PushBack(rapidjson::StringRef(node.Remark.c_str()),
                                allocator);
  };

  for (Proxy &x : nodes) {
    const auto trace = group_plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    prepareRemark(x, used_remarks, ext.append_proxy_type, false);

    const auto udp = resolveNodeOption(ext.udp, x.UDP);
    const auto xudp = resolveNodeOption(ext.xudp, x.XUDP);
    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);
    auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);

    rapidjson::Value proxy(rapidjson::kObjectType);
    switch (x.Type) {
    case ProxyType::Shadowsocks: {
      addSingBoxCommonMembers(proxy, x, "shadowsocks", allocator);
      proxy.AddMember("method", rapidjson::StringRef(x.EncryptMethod.c_str()),
                      allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                      allocator);
      if (!x.Plugin.empty() && !x.PluginOption.empty()) {
        if (x.Plugin == "simple-obfs")
          x.Plugin = "obfs-local";
        if (x.Plugin != "obfs-local" && x.Plugin != "v2ray-plugin") {
          trace.reject(NodeReason::Plugin);
          continue;
        }
        proxy.AddMember("plugin", rapidjson::StringRef(x.Plugin.c_str()),
                        allocator);
        proxy.AddMember("plugin_opts",
                        rapidjson::StringRef(x.PluginOption.c_str()),
                        allocator);
      }
      break;
    }
    // ShadowsocksR 不在当前 sing-box 出站生成范围内。
    case ProxyType::VMess: {
      if (!singBoxTransportSupported(x)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if (!x.PacketEncoding.empty() && x.PacketEncoding != "none" &&
          x.PacketEncoding != "xudp") {
        trace.reject(NodeReason::Packet);
        continue;
      }
      addSingBoxCommonMembers(proxy, x, "vmess", allocator);
      proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()),
                      allocator);
      proxy.AddMember("alter_id", x.AlterId, allocator);
      proxy.AddMember("security", rapidjson::StringRef(x.EncryptMethod.c_str()),
                      allocator);
      if (x.PacketEncoding == "xudp")
        proxy.AddMember("packet_encoding",
                        rapidjson::StringRef(x.PacketEncoding.c_str()),
                        allocator);

      auto transport = buildSingBoxTransport(x, allocator);
      if (!transport.ObjectEmpty())
        proxy.AddMember("transport", transport, allocator);
      break;
    }
    case ProxyType::VLESS: {
      if (!singBoxTransportSupported(x)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if (!x.PacketEncoding.empty() && x.PacketEncoding != "none" &&
          x.PacketEncoding != "xudp") {
        trace.reject(NodeReason::Packet);
        continue;
      }
      addSingBoxCommonMembers(proxy, x, "vless", allocator);
      tfo.define(x.SingBoxVlessTCPFastOpen);
      proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()),
                      allocator);
      const bool emit_xudp = x.PacketEncoding == "xudp" ||
                             (x.PacketEncoding.empty() && xudp && udp);
      if (emit_xudp)
        proxy.AddMember("packet_encoding", rapidjson::StringRef("xudp"),
                        allocator);
      if (!x.Flow.empty())
        proxy.AddMember("flow", rapidjson::StringRef(x.Flow.c_str()),
                        allocator);
      auto transport = buildSingBoxTransport(x, allocator);
      if (!transport.ObjectEmpty())
        proxy.AddMember("transport", transport, allocator);
      break;
    }
    case ProxyType::Trojan: {
      if (!singBoxTransportSupported(x)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      addSingBoxCommonMembers(proxy, x, "trojan", allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                      allocator);

      auto transport = buildSingBoxTransport(x, allocator);
      if (!transport.ObjectEmpty())
        proxy.AddMember("transport", transport, allocator);
      break;
    }
    case ProxyType::WireGuard: {
      if (!wireGuardStructuredConfigIsSafe(x)) {
        trace.reject(NodeReason::WireGuard);
        continue;
      }
      const auto structured_peers = wireGuardPeers(x);
      wireguard_nodes_emitted++;
      wireguard_peers_emitted += structured_peers.size();
      addSingBoxWireGuard(proxy, x, structured_peers, wireguard_endpoint,
                          allocator);
      if (wireguard_endpoint) {
        // Endpoint tags can still be selected by groups. Record the node
        // here and skip the outbound-only TLS and network defaults below.
        endpoints.PushBack(proxy, allocator);
        record_node(x);
        trace.option(NodeField::Scv, ext.skip_cert_verify, x.AllowInsecure, false);
        generation_tracker.markEmitted();
        continue;
      }
      break;
    }
    case ProxyType::HTTP:
    case ProxyType::HTTPS: {
      addSingBoxCommonMembers(proxy, x, "http", allocator);
      proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()),
                      allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                      allocator);
      break;
    }
    case ProxyType::SOCKS5: {
      addSingBoxCommonMembers(proxy, x, "socks", allocator);
      proxy.AddMember("version", "5", allocator);
      proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()),
                      allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                      allocator);
      break;
    }
    case ProxyType::Hysteria: {
      if (!addSingBoxHysteria(proxy, x, scv, allocator)) {
        trace.reject(NodeReason::Options);
        continue;
      }
      break;
    }
    case ProxyType::Hysteria2: {
      if (!x.Hysteria2RealmUrl.empty() ||
          !x.Hysteria2GeckoMinPacketSize.empty() ||
          !x.Hysteria2GeckoMaxPacketSize.empty()) {
        trace.reject(NodeReason::Options);
        continue;
      }
      addSingBoxHysteria2(proxy, x, scv, allocator);
      break;
    }
    case ProxyType::TUIC: {
      // sing-box implements TUIC v5, whose share links carry UUID/password.
      // TUIC v4 token links remain available to clients such as Surge but
      // cannot be represented by this outbound schema.
      if (x.UserId.empty() || x.Password.empty()) {
        trace.reject(NodeReason::Missing);
        continue;
      }
      addSingBoxTuic(proxy, x, scv, allocator);
      break;
    }
    case ProxyType::AnyTLS: {
      addSingBoxCommonMembers(proxy, x, "anytls", allocator);
      proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()),
                      allocator);
      if (x.IdleSessionCheckInterval != 30) {
        const std::string value =
            std::to_string(x.IdleSessionCheckInterval) + "s";
        proxy.AddMember("idle_session_check_interval",
                        rapidjson::Value(value.c_str(), allocator), allocator);
      }
      if (x.IdleSessionTimeout != 30) {
        const std::string value = std::to_string(x.IdleSessionTimeout) + "s";
        proxy.AddMember("idle_session_timeout",
                        rapidjson::Value(value.c_str(), allocator), allocator);
      }
      if (x.MinIdleSession != 0)
        proxy.AddMember("min_idle_session", x.MinIdleSession, allocator);
      break;
    }
    case ProxyType::Snell: {
      snell_nodes_input++;
      if (!snell_outbound || !addSingBoxSnell(proxy, x, ext.udp, allocator)) {
        trace.reject(snell_outbound ? NodeReason::Options : NodeReason::Disabled);
        continue;
      }
      if (x.SnellVersion == 5)
        snell_v5_normalized++;
      snell_nodes_emitted++;
      break;
    }
    default:
      continue;
    }
    // AnyTLS always needs TLS, even when the input format has no TLS flag.
    // Hysteria v1 already writes its mandatory TLS object above.
    const bool anytls = x.Type == ProxyType::AnyTLS;
    if (anytls || (x.TLSSecure && x.Type != ProxyType::Hysteria &&
                   x.Type != ProxyType::Snell)) {
      rapidjson::Value tls(rapidjson::kObjectType);
      tls.AddMember("enabled", true, allocator);
      const auto &sni = anytls && !x.SNI.empty() ? x.SNI : x.ServerName;
      if (!sni.empty())
        tls.AddMember("server_name", rapidjson::StringRef(sni.c_str()),
                      allocator);
      addSingBoxAlpn(tls, x, allocator);
      if (!anytls || !scv.is_undef())
        tls.AddMember("insecure", buildBooleanValue(scv), allocator);
      const bool has_reality = !x.PublicKey.empty() || !x.ShortId.empty();
      if (!x.Fingerprint.empty() && !has_reality) {
        rapidjson::Value utls(rapidjson::kObjectType);
        utls.AddMember("enabled", true, allocator);
        utls.AddMember("fingerprint",
                       rapidjson::StringRef(x.Fingerprint.c_str()), allocator);
        tls.AddMember("utls", utls, allocator);
      }
      if (has_reality) {
        rapidjson::Value reality(rapidjson::kObjectType);
        rapidjson::Value utls(rapidjson::kObjectType);
        utls.AddMember("enabled", true, allocator);
        utls.AddMember(
            "fingerprint",
            rapidjson::StringRef(x.Fingerprint.empty() ? "chrome"
                                                       : x.Fingerprint.c_str()),
            allocator);
        tls.AddMember("utls", utls, allocator);
        reality.AddMember("enabled", true, allocator);
        if (!x.PublicKey.empty()) {
          reality.AddMember("public_key",
                            rapidjson::StringRef(x.PublicKey.c_str()),
                            allocator);
        }
        reality.AddMember("short_id",
                          rapidjson::StringRef(x.ShortId.c_str()), allocator);
        tls.AddMember("reality", reality, allocator);
      }
      proxy.AddMember("tls", tls, allocator);
    }
    if (trace && !ext.skip_cert_verify.is_undef()) {
      // Hysteria and TUIC can build their own TLS object even without a
      // source TLS flag. Inspect the actual outbound after both paths.
      const auto tls = proxy.FindMember("tls");
      trace.option(NodeField::Scv, ext.skip_cert_verify, x.AllowInsecure,
                   tls != proxy.MemberEnd() && tls->value.IsObject() &&
                       tls->value.HasMember("insecure"));
    }
    // AnyTLS is TCP-only and its sing-box outbound schema has no `network`
    // field. Other supported outbounds use this field to apply a TCP-only
    // override when UDP is disabled globally.
    if (!udp.is_undef() && !udp && x.Type != ProxyType::AnyTLS &&
        x.Type != ProxyType::Snell &&
        !(x.Type == ProxyType::Hysteria &&
          !x.TransferProtocol.empty())) {
      proxy.AddMember("network", "tcp", allocator);
      trace.option(NodeField::Udp, ext.udp, x.UDP);
    }
    if (!tfo.is_undef() && x.Type != ProxyType::AnyTLS) {
      proxy.AddMember("tcp_fast_open", buildBooleanValue(tfo), allocator);
      trace.option(NodeField::Tfo, ext.tfo, x.TCPFastOpen);
    } else if (anytls) {
      trace.option(NodeField::Tfo, ext.tfo, x.TCPFastOpen, false);
    }
    record_node(x);
    outbounds.PushBack(proxy, allocator);
    if (x.Type == ProxyType::Snell && x.SnellVersion == 5) {
      trace.field(NodeField::Version, NodeFieldAction::Normalized);
      generation_tracker.markEmitted(NodeDecision::Approximate, NodeReason::Snell5);
    } else if (x.Type == ProxyType::Shadowsocks && !x.Plugin.empty() && x.PluginOption.empty()) {
      trace.field(NodeField::Plugin, NodeFieldAction::Omitted);
      generation_tracker.markEmitted(NodeDecision::Approximate, NodeReason::PluginOmitted);
    } else {
      generation_tracker.markEmitted();
    }
  }

  if (wireguard_nodes_emitted > 0) {
    writeLog(LOG_LEVEL_INFO,
             "SINGBOX_WIREGUARD_GENERATION schema=" +
                 std::string(wireguard_endpoint ? "endpoint" : "outbound") +
                 " nodes=" + std::to_string(wireguard_nodes_emitted) +
                 " peers=" + std::to_string(wireguard_peers_emitted));
  }

  if (snell_nodes_input > 0) {
    writeLog(LOG_LEVEL_INFO,
             "SINGBOX_SNELL_GENERATION enabled=" +
                 std::string(snell_outbound ? "true" : "false") +
                 " input=" + std::to_string(snell_nodes_input) +
                 " emitted=" + std::to_string(snell_nodes_emitted) +
                 " normalized_v5=" + std::to_string(snell_v5_normalized) +
                 " minimum_version=" +
                 std::string(snell_nodes_emitted > 0 ? "1.14.0" : "none"));
  }

  if (ext.nodelist) {
    json | AddMemberOrReplace("outbounds", outbounds, allocator);
    if (wireguard_endpoint)
      json | AddMemberOrReplace("endpoints", endpoints, allocator);
    return;
  }

  group_plan.validateNodeNames(used_remarks);
  if (group_plan.structured() && add_clash_modes && used_remarks.contains("GLOBAL"))
    throw subscription::PolicyNameConflict{};
  for (const auto &entry : group_plan.entries()) {
    const auto &x = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;
    string_array filtered_nodelist;
    for (const auto &selector : entry.selectors())
      groupGenerate(selector, nodelist, filtered_nodelist, true, ext);

    const size_t local_count = filtered_nodelist.size();
    if (local_count == 0)
      filtered_nodelist.emplace_back("DIRECT");

    rapidjson::Value group(rapidjson::kObjectType);

    group.AddMember("type", rapidjson::Value(projection.type, allocator),
                    allocator);
    group.AddMember("tag", rapidjson::Value(x.Name.c_str(), allocator),
                    allocator);

    rapidjson::Value group_outbounds(rapidjson::kArrayType);
    for (const std::string &y : filtered_nodelist) {
      group_outbounds.PushBack(rapidjson::Value(y.c_str(), allocator),
                               allocator);
    }
    group.AddMember("outbounds", group_outbounds, allocator);

    if (projection.probe) {
      group.AddMember("url", rapidjson::Value(x.Url.c_str(), allocator),
                      allocator);
      group.AddMember("interval",
                      rapidjson::Value(
                          formatSingBoxInterval(x.Interval).c_str(), allocator),
                      allocator);
      if (x.Tolerance > 0)
        group.AddMember("tolerance", x.Tolerance, allocator);
    }
    outbounds.PushBack(group, allocator);
    if (group_plan.tracing())
      group_plan.recordGroup(entry, local_count, 0,
                             local_count == 0 ? subscription::GroupFallback::Direct
                                              : subscription::GroupFallback::None);
  }

  if (add_clash_modes) {
    auto global_group = rapidjson::Value(rapidjson::kObjectType);
    global_group.AddMember("type", "selector", allocator);
    global_group.AddMember("tag", "GLOBAL", allocator);
    global_group.AddMember("outbounds", global_outbounds, allocator);
    outbounds.PushBack(global_group, allocator);
  }

  json | AddMemberOrReplace("outbounds", outbounds, allocator);
  if (wireguard_endpoint)
    json | AddMemberOrReplace("endpoints", endpoints, allocator);
}

std::string proxyToSingBox(std::vector<Proxy> &nodes,
                           const std::string &base_conf,
                           std::vector<RulesetContent> &ruleset_content_array,
                           const ProxyGroupConfigs &extra_proxy_group,
                           extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::SingBox);
  return generateSingBoxConfig(nodes, base_conf, ruleset_content_array,
                               group_plan, ext, max_output_bytes);
}

std::string generateSingBoxConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  ext.target_generation_stats = TargetGenerationStats{};
  ext.target_generation_stats.input_nodes = nodes.size();
  using namespace rapidjson_ext;
  rapidjson::Document json;

  if (!ext.nodelist) {
    json.Parse(base_conf.data());
    if (json.HasParseError()) {
      writeLog(LOG_LEVEL_ERROR,
          "sing-box 基础配置加载失败：" +
              std::string(rapidjson::GetParseError_En(json.GetParseError())));
      return "";
    }
  } else {
    json.SetObject();
  }

  buildSingBoxOutbounds(nodes, json, group_plan, ext);

  if (ext.nodelist || !ext.enable_rule_generator)
    return json | SerializeObject(max_output_bytes);

  rulesetToSingBoxPlanned(json, ruleset_content_array, ext.overwrite_original_rules,
                          ext.rule_stats, max_output_bytes, group_plan.ruleOutcomes());

  return json | SerializeObject(max_output_bytes);
}
