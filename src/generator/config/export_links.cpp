#include "subexport_internal.h"
#include "planned_export.h"

#include <algorithm>
#include <cmath>
#include <optional>
#include <unordered_map>

#include "parser/mieru_uri.h"
#include "parser/subscription_userinfo.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/base64/base64.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/time_compat.h"
#include "utils/urlencode.h"

using namespace subexport;

extern string_array ss_ciphers, ssr_ciphers;

static bool isShadowsocks2022Method(const std::string &method) {
  return startsWith(method, "2022-");
}

namespace subexport {

std::string shadowsocksShareLink(const Proxy &proxy,
                                        bool include_group,
                                        bool include_remark) {
  std::string userinfo;
  if (isShadowsocks2022Method(proxy.EncryptMethod)) {
    userinfo = urlEncode(proxy.EncryptMethod) + ":" + urlEncode(proxy.Password);
  } else {
    userinfo = urlSafeBase64Encode(proxy.EncryptMethod + ":" + proxy.Password);
  }

  std::vector<std::string> query;
  if (!proxy.Plugin.empty()) {
    std::string plugin = proxy.Plugin;
    if (!proxy.PluginOption.empty())
      plugin += ";" + proxy.PluginOption;
    query.emplace_back("plugin=" + urlEncode(plugin));
  }
  if (include_group && !proxy.Group.empty())
    query.emplace_back("group=" + urlSafeBase64Encode(proxy.Group));

  std::string result = "ss://" + userinfo + "@" +
                       shareLinkHost(proxy.Hostname) + ":" +
                       std::to_string(proxy.Port);
  if (!query.empty())
    result += "/?" + join(query, "&");
  if (include_remark && !proxy.Remark.empty())
    result += "#" + urlEncode(proxy.Remark);
  return result;
}

std::string shadowsocksRShareLink(const Proxy &proxy) {
  return "ssr://" +
         urlSafeBase64Encode(
             shareLinkHost(proxy.Hostname) + ":" +
             std::to_string(proxy.Port) + ":" + proxy.Protocol + ":" +
             proxy.EncryptMethod + ":" + proxy.OBFS + ":" +
             urlSafeBase64Encode(proxy.Password) + "/?group=" +
             urlSafeBase64Encode(proxy.Group) + "&remarks=" +
             urlSafeBase64Encode(proxy.Remark) + "&obfsparam=" +
             urlSafeBase64Encode(proxy.OBFSParam) + "&protoparam=" +
             urlSafeBase64Encode(proxy.ProtocolParam));
}

} // namespace subexport

static void appendShareQuery(std::vector<std::string> &query,
                             const std::string &key,
                             const std::string &value) {
  if (!value.empty())
    query.emplace_back(key + "=" + urlEncode(value));
}

static std::string joinShareQuery(const std::vector<std::string> &query) {
  return query.empty() ? std::string() : "?" + join(query, "&");
}

static bool hysteriaShareLinkFields(const Proxy &proxy,
                                    std::string &protocol,
                                    std::string &alpn,
                                    std::string &obfs_mode,
                                    std::string &up_mbps,
                                    std::string &down_mbps,
                                    bool &allow_insecure) {
  protocol = toLower(trim(proxy.FakeType));
  if (protocol.empty())
    protocol = "udp";
  int normalized_up = 0, normalized_down = 0;
  if ((protocol != "udp" && protocol != "wechat-video" &&
       protocol != "faketcp") ||
      !parseMbpsValue(proxy.UpMbps, normalized_up) || normalized_up <= 0 ||
      !parseMbpsValue(proxy.DownMbps, normalized_down) ||
      normalized_down <= 0 || !proxy.Auth.empty() ||
      !proxy.Ports.empty() || !proxy.HysteriaHopInterval.empty() ||
      !proxy.TransferProtocol.empty() || !proxy.UnderlyingProxy.empty() ||
      !proxy.Fingerprint.empty() || !proxy.PublicKey.empty() ||
      !proxy.ShortId.empty() || !proxy.TCPFastOpen.is_undef() ||
      !proxy.UDP.is_undef() || !proxy.TLS13.is_undef())
    return false;
  up_mbps = std::to_string(normalized_up);
  down_mbps = std::to_string(normalized_down);

  alpn = proxy.Alpn;
  if (!proxy.AlpnList.empty()) {
    if (proxy.AlpnList.size() != 1 ||
        (!alpn.empty() && alpn != proxy.AlpnList.front()))
      return false;
    alpn = proxy.AlpnList.front();
  }

  obfs_mode = toLower(trim(proxy.OBFS));
  if (!obfs_mode.empty() && obfs_mode != "xplus")
    return false;
  if (obfs_mode.empty() && !proxy.OBFSParam.empty())
    obfs_mode = "xplus";

  const std::string insecure = toLower(trim(proxy.Insecure));
  if (!insecure.empty() && insecure != "0" && insecure != "1" &&
      insecure != "false" && insecure != "true")
    return false;
  const bool insecure_text = insecure == "1" || insecure == "true";
  if (!proxy.AllowInsecure.is_undef() &&
      proxy.AllowInsecure.get() != insecure_text && !insecure.empty())
    return false;
  allow_insecure = insecure_text ||
                   (!proxy.AllowInsecure.is_undef() &&
                    proxy.AllowInsecure.get());
  return true;
}

static bool anyTlsShareLinkFields(const Proxy &proxy, std::string &sni,
                                  bool &allow_insecure) {
  sni = proxy.ServerName.empty() ? proxy.SNI : proxy.ServerName;
  if (!proxy.ServerName.empty() && !proxy.SNI.empty() &&
      proxy.ServerName != proxy.SNI)
    return false;
  const std::string tls = toLower(trim(proxy.TLSStr));
  if (proxy.Password.empty() || (!tls.empty() && tls != "tls") ||
      !proxy.PublicKey.empty() || !proxy.ShortId.empty() ||
      !proxy.Alpn.empty() || !proxy.AlpnList.empty() ||
      !proxy.Fingerprint.empty() || proxy.IdleSessionCheckInterval != 30 ||
      proxy.IdleSessionTimeout != 30 || proxy.MinIdleSession != 0 ||
      !proxy.UnderlyingProxy.empty() || !proxy.TCPFastOpen.is_undef() ||
      !proxy.UDP.is_undef() || !proxy.XUDP.is_undef() ||
      !proxy.TLS13.is_undef() ||
      (!proxy.Host.empty() && proxy.Host != proxy.Hostname))
    return false;
  allow_insecure = !proxy.AllowInsecure.is_undef() &&
                   proxy.AllowInsecure.get();
  return true;
}

static std::string vmessLinkConstruct(const Proxy &proxy) {
  const std::string port = std::to_string(proxy.Port);
  const std::string alter_id = std::to_string(proxy.AlterId);
  rapidjson::StringBuffer sb;
  rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
  writer.StartObject();
  writer.Key("v");
  writer.String("2");
  writer.Key("ps");
  writer.String(proxy.Remark.data());
  writer.Key("add");
  writer.String(proxy.Hostname.data());
  writer.Key("port");
  writer.String(port.data());
  writer.Key("type");
  const std::string transport_type =
      (proxy.TransferProtocol == "grpc" || proxy.TransferProtocol == "xhttp")
          ? proxy.GRPCMode
          : proxy.FakeType;
  writer.String(transport_type.empty() ? "none" : transport_type.data());
  writer.Key("id");
  writer.String(proxy.UserId.data());
  writer.Key("aid");
  writer.String(alter_id.data());
  writer.Key("scy");
  writer.String(proxy.EncryptMethod.empty() ? "auto"
                                             : proxy.EncryptMethod.data());
  writer.Key("net");
  writer.String(proxy.TransferProtocol.empty() ? "tcp"
                                                : proxy.TransferProtocol.data());
  writer.Key("path");
  const std::string &transport_path =
      proxy.TransferProtocol == "quic"
          ? proxy.QUICSecret
          : (proxy.TransferProtocol == "grpc" &&
                     !proxy.GRPCServiceName.empty()
                 ? proxy.GRPCServiceName
                 : proxy.Path);
  writer.String(transport_path.data());
  writer.Key("host");
  writer.String((proxy.TransferProtocol == "quic" ? proxy.QUICSecure
                                                    : proxy.Host)
                    .data());
  writer.Key("tls");
  writer.String(proxy.TLSSecure
                    ? (proxy.TLSStr.empty() ? "tls" : proxy.TLSStr.data())
                    : "");
  if (!proxy.ServerName.empty()) {
    writer.Key("sni");
    writer.String(proxy.ServerName.data());
  }
  if (!proxy.AlpnList.empty()) {
    writer.Key("alpn");
    writer.String(join(proxy.AlpnList, ",").data());
  }
  if (!proxy.Fingerprint.empty()) {
    writer.Key("fp");
    writer.String(proxy.Fingerprint.data());
  }
  if (!proxy.PublicKey.empty()) {
    writer.Key("pbk");
    writer.String(proxy.PublicKey.data());
  }
  if (!proxy.ShortId.empty()) {
    writer.Key("sid");
    writer.String(proxy.ShortId.data());
  }
  for (const auto &[key, value] : proxy.XrayLinkOptions) {
    writer.Key(key.data());
    writer.String(value.data());
  }
  writer.EndObject();
  return sb.GetString();
}

namespace {

enum class SingleLinkDialect { Legacy, Shadowrocket };

struct SingleLinkProfile {
  bool shadowsocks;
  bool shadowsocksr;
  bool vmess;
  bool trojan;
  bool hysteria2;
  bool vless;
  SingleLinkDialect dialect;
};

static SingleLinkProfile legacySingleLinkProfile(SingleLinkTypes types) {
  return {
      (types & SingleLinkType::Shadowsocks) != 0,
      (types & SingleLinkType::ShadowsocksR) != 0,
      (types & SingleLinkType::VMess) != 0,
      (types & SingleLinkType::Trojan) != 0,
      (types & SingleLinkType::Hysteria2) != 0,
      (types & SingleLinkType::VLESS) != 0,
      SingleLinkDialect::Legacy,
  };
}

static constexpr SingleLinkProfile kShadowrocketSingleLinkProfile = {
    true, true, true, true, true, true, SingleLinkDialect::Shadowrocket,
};

struct ShadowrocketMieruGroup {
  std::vector<const Proxy *> members;
  bool built = false;
  bool valid = false;
  bool written = false;
  std::string link;
};

static std::string mieruBindingSpec(const Proxy &node) {
  return node.Ports.empty() ? std::to_string(node.Port) : node.Ports;
}

static bool shadowrocketMieruNodeIsPortable(const Proxy &node) {
  if (node.Type != ProxyType::Mieru || node.MieruSourceId.empty() ||
      node.MieruProfile.empty() || node.MieruHasUnknownParameters ||
      node.Username.empty() || node.Password.empty() || node.Hostname.empty() ||
      !node.UnderlyingProxy.empty() || node.TCPFastOpen.get() ||
      node.AllowInsecure.get() || node.TLS13.get() || node.XUDP.get() ||
      !node.UDP.get() ||
      (node.Mtu != 0 && (node.Mtu < 1280 || node.Mtu > 1400)) ||
      !isValidMieruMultiplexing(node.Multiplexing) ||
      !isValidMieruHandshakeMode(node.MieruHandshakeMode) ||
      !isValidMieruTrafficPattern(node.MieruTrafficPattern))
    return false;
  MieruPortBinding binding;
  return parseMieruPortBinding(mieruBindingSpec(node),
                               node.TransferProtocol, binding);
}

static bool sameMieruResource(const Proxy &left, const Proxy &right) {
  return left.Username == right.Username &&
         left.Password == right.Password &&
         left.Hostname == right.Hostname &&
         left.Mtu == right.Mtu &&
         left.Multiplexing == right.Multiplexing &&
         left.MieruProfile == right.MieruProfile &&
         left.MieruSourceRemark == right.MieruSourceRemark &&
         left.MieruHasUnknownParameters == right.MieruHasUnknownParameters &&
         left.MieruHandshakeMode == right.MieruHandshakeMode &&
         left.MieruTrafficPattern == right.MieruTrafficPattern;
}

static bool buildShadowrocketMieruGroup(std::vector<const Proxy *> &members,
                                        std::string &link) {
  if (members.empty())
    return false;
  std::sort(members.begin(), members.end(), [](const Proxy *left,
                                                const Proxy *right) {
    return left->MieruBindingIndex < right->MieruBindingIndex;
  });

  const Proxy &first = *members.front();
  if (!shadowrocketMieruNodeIsPortable(first))
    return false;
  MieruSimpleConfig config;
  config.username = first.Username;
  config.password = first.Password;
  config.host = first.Hostname;
  config.profile = first.MieruProfile;
  config.mtu = first.Mtu;
  config.multiplexing = first.Multiplexing;
  config.handshake_mode = first.MieruHandshakeMode;
  config.traffic_pattern = first.MieruTrafficPattern;
  config.has_unknown_parameters = first.MieruHasUnknownParameters;

  std::string effective_remark;
  bool has_effective_remark = false;
  uint32_t previous_index = 0;
  bool has_previous_index = false;
  for (const Proxy *member : members) {
    if (!shadowrocketMieruNodeIsPortable(*member) ||
        !sameMieruResource(first, *member) ||
        (has_previous_index &&
         member->MieruBindingIndex == previous_index))
      return false;
    previous_index = member->MieruBindingIndex;
    has_previous_index = true;

    MieruPortBinding binding;
    if (!parseMieruPortBinding(mieruBindingSpec(*member),
                               member->TransferProtocol, binding))
      return false;
    const std::string suffix =
        ":" + binding.port + "/" + binding.protocol;
    std::string member_remark = member->Remark;
    if (endsWith(member_remark, suffix))
      member_remark.erase(member_remark.size() - suffix.size());
    if (!has_effective_remark) {
      effective_remark = std::move(member_remark);
      has_effective_remark = true;
    } else if (effective_remark != member_remark) {
      return false;
    }
    config.port_bindings.emplace_back(std::move(binding));
  }

  const std::string source_base = first.MieruSourceRemark.empty()
                                      ? first.MieruProfile
                                      : first.MieruSourceRemark;
  config.remark = effective_remark == source_base
                      ? first.MieruSourceRemark
                      : effective_remark;
  return buildMieruSimpleUri(config, link);
}

static std::string hysteria2ShareLink(const Proxy &x) {
  std::vector<std::string> query;
  appendShareQuery(query, "insecure", x.AllowInsecure.get() ? "1" : "0");
  appendShareQuery(query, "obfs", x.OBFSParam);
  appendShareQuery(query, "obfs-password", x.OBFSPassword);
  appendShareQuery(query, "sni", x.ServerName);
  appendShareQuery(query, "pinSHA256", x.Fingerprint);
  appendShareQuery(query, "ech", x.Hysteria2ECH);
  appendShareQuery(query, "minPacketSize", x.Hysteria2GeckoMinPacketSize);
  appendShareQuery(query, "maxPacketSize", x.Hysteria2GeckoMaxPacketSize);
  if (!x.Hysteria2RealmUrl.empty()) {
    // Realm URLs carry auth in the query and may already have parameters.
    appendShareQuery(query, "auth", x.Password);
    std::string link = "hysteria2+" + x.Hysteria2RealmUrl;
    const std::string query_string = joinShareQuery(query);
    if (!query_string.empty())
      link += (link.find('?') == std::string::npos ? "?" : "&") +
              query_string.substr(1);
    return link + "#" + urlEncode(x.Remark);
  }
  const std::string port_spec = hysteria2PortSpec(x);
  return "hysteria2://" +
         (x.Password.empty() ? std::string() : urlEncode(x.Password) + "@") +
         shareLinkHost(x.Hostname) + ":" + port_spec + "/" +
         joinShareQuery(query) + "#" + urlEncode(x.Remark);
}

static void appendVlessTransportQuery(const Proxy &x,
                                      std::vector<std::string> &query) {
  const auto &fake_type = x.FakeType, &host = x.Host, &path = x.Path;
  switch (hash_(x.TransferProtocol)) {
  case "tcp"_hash:
    appendShareQuery(query, "headerType", fake_type);
    if (fake_type == "http") {
      appendShareQuery(query, "host", host);
      appendShareQuery(query, "path", path.empty() ? "/" : path);
    }
    break;
  case "kcp"_hash:
    appendShareQuery(query, "headerType", fake_type);
    appendShareQuery(query, "seed", path);
    break;
  case "ws"_hash:
  case "http"_hash:
  case "httpupgrade"_hash:
    appendShareQuery(query, "headerType", fake_type);
    appendShareQuery(query, "host", host);
    appendShareQuery(query, "path", path.empty() ? "/" : path);
    break;
  case "grpc"_hash:
    appendShareQuery(query, "serviceName", x.GRPCServiceName);
    appendShareQuery(query, "mode", x.GRPCMode);
    appendShareQuery(query, "authority", xrayLinkOption(x, "authority"));
    break;
  case "xhttp"_hash:
    appendShareQuery(query, "host", host);
    appendShareQuery(query, "path", path.empty() ? "/" : path);
    appendShareQuery(query, "mode", x.GRPCMode);
    appendShareQuery(query, "extra", xrayLinkOption(x, "extra"));
    break;
  case "quic"_hash:
    appendShareQuery(query, "headerType", fake_type);
    appendShareQuery(query, "quicSecurity", x.QUICSecure);
    appendShareQuery(query, "key", x.QUICSecret);
    break;
  default:
    break;
  }
}

static void appendTrojanTransportQuery(const Proxy &x,
                                       std::vector<std::string> &query) {
  // Trojan stores the gRPC service and QUIC key in Path, unlike VLESS.
  const auto &transproto = x.TransferProtocol, &fake_type = x.FakeType,
             &host = x.Host, &path = x.Path;
  if (transproto == "tcp") {
    appendShareQuery(query, "headerType", fake_type);
    if (fake_type == "http") {
      appendShareQuery(query, "host", host);
      appendShareQuery(query, "path", path.empty() ? "/" : path);
    }
  } else if (transproto == "kcp") {
    appendShareQuery(query, "headerType", fake_type);
    appendShareQuery(query, "seed", path);
  } else if (transproto == "ws" || transproto == "http" ||
             transproto == "httpupgrade") {
    appendShareQuery(query, "host", host);
    appendShareQuery(query, "path", path.empty() ? "/" : path);
  } else if (transproto == "grpc") {
    appendShareQuery(query, "serviceName", path);
    appendShareQuery(query, "mode", x.GRPCMode);
    appendShareQuery(query, "authority", xrayLinkOption(x, "authority"));
  } else if (transproto == "xhttp") {
    appendShareQuery(query, "host", host);
    appendShareQuery(query, "path", path.empty() ? "/" : path);
    appendShareQuery(query, "mode", x.GRPCMode);
    appendShareQuery(query, "extra", xrayLinkOption(x, "extra"));
  } else if (transproto == "quic") {
    appendShareQuery(query, "headerType", fake_type);
    appendShareQuery(query, "quicSecurity", host);
    appendShareQuery(query, "key", path);
  }
}

static std::string proxyToSingleProfile(const std::vector<Proxy> &nodes,
                                        const SingleLinkProfile &profile,
                                        extra_settings &ext,
                                        size_t max_output_bytes,
                                        const subscription::ExportPlan &plan) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  std::string proxyStr;
  // Apply the output limit to the representation returned to the caller.
  // The subscription uses one Base64 stream across all links and newlines.
  std::optional<BoundedOutputSink> plain_links;
  std::optional<Base64OutputSink> encoded_links;
  if (ext.nodelist)
    plain_links.emplace(max_output_bytes);
  else
    encoded_links.emplace(max_output_bytes);
  auto append_link = [&](std::string_view value) {
    if (ext.nodelist)
      plain_links->append(value);
    else
      encoded_links->append(value);
  };
  const bool ss = profile.shadowsocks;
  const bool ssr = profile.shadowsocksr;
  const bool vmess = profile.vmess;
  const bool trojan = profile.trojan;
  const bool hysteria2 = profile.hysteria2;
  const bool vless = profile.vless;
  const bool shadowrocket = profile.dialect == SingleLinkDialect::Shadowrocket;
  // A Mieru resource can span nonadjacent nodes after filtering or sorting.
  // Collect its bindings before emitting a link at the first surviving node.
  std::unordered_map<std::string, ShadowrocketMieruGroup> mieru_groups;
  if (shadowrocket) {
    for (const Proxy &node : nodes) {
      if (node.Type == ProxyType::Mieru && !node.MieruSourceId.empty())
        mieru_groups[node.MieruSourceId].members.push_back(&node);
    }
  }

  for (const Proxy &x : nodes) {
    const auto trace = plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    NodeReason mapping = NodeReason::None;
    proxyStr.clear();
    const std::string &remark = x.Remark, &hostname = x.Hostname,
                      &sni = x.ServerName, &password = x.Password,
                      &method = x.EncryptMethod, &plugin = x.Plugin,
                      &protocol = x.Protocol, &flow = x.Flow,
                      &pbk = x.PublicKey, &sid = x.ShortId,
                      &fp = x.Fingerprint,
                      &packet_encoding = x.PacketEncoding,
                      &obfs = x.OBFS, &id = x.UserId,
                      &transproto = x.TransferProtocol, &tls = x.TLSStr;
    const std::vector<string> &alpns = x.AlpnList;
    std::string port = std::to_string(x.Port);
    switch (x.Type) {
    case ProxyType::Shadowsocks:
      if (ss) {
        proxyStr = shadowsocksShareLink(x, false);
      } else if (ssr) {
        if (std::find(ssr_ciphers.begin(), ssr_ciphers.end(), method) !=
                ssr_ciphers.end() &&
            plugin.empty()) {
          Proxy converted = x;
          converted.Protocol = "origin";
          converted.OBFS = "plain";
          proxyStr = shadowsocksRShareLink(converted);
          mapping = NodeReason::SsToSsr;
        } else {
          trace.reject(plugin.empty() ? NodeReason::Cipher : NodeReason::Plugin);
          continue;
        }
      } else
        continue;
      break;
    case ProxyType::ShadowsocksR:
      if (ssr) {
        proxyStr = shadowsocksRShareLink(x);
      } else if (ss) {
        if (std::find(ss_ciphers.begin(), ss_ciphers.end(), method) !=
                ss_ciphers.end() &&
            protocol == "origin" && obfs == "plain") {
          Proxy converted = x;
          converted.Plugin.clear();
          converted.PluginOption.clear();
          proxyStr = shadowsocksShareLink(converted, false);
          mapping = NodeReason::SsrToSs;
        } else {
          trace.reject(protocol != "origin" || obfs != "plain"
                           ? NodeReason::Options : NodeReason::Cipher);
          continue;
        }
      } else
        continue;
      break;
    case ProxyType::VMess:
      if (!vmess)
        continue;
      proxyStr = "vmess://" + base64Encode(vmessLinkConstruct(x));
      break;
    case ProxyType::Hysteria2:
      if (!hysteria2)
        continue;
      proxyStr = hysteria2ShareLink(x);
      break;
    case ProxyType::Hysteria:
      if (!shadowrocket)
        continue;
      {
        std::string hysteria_protocol, hysteria_alpn, hysteria_obfs,
            hysteria_up, hysteria_down;
        bool allow_insecure = false;
        if (!hysteriaShareLinkFields(x, hysteria_protocol, hysteria_alpn,
                                     hysteria_obfs, hysteria_up,
                                     hysteria_down, allow_insecure)) {
          trace.reject(NodeReason::Options);
          continue;
        }
        std::vector<std::string> query;
        appendShareQuery(query, "protocol", hysteria_protocol);
        appendShareQuery(query, "auth", x.AuthStr);
        appendShareQuery(query, "peer", sni);
        if (allow_insecure)
          appendShareQuery(query, "insecure", "1");
        appendShareQuery(query, "upmbps", hysteria_up);
        appendShareQuery(query, "downmbps", hysteria_down);
        appendShareQuery(query, "alpn", hysteria_alpn);
        appendShareQuery(query, "obfs", hysteria_obfs);
        appendShareQuery(query, "obfsParam", x.OBFSParam);
        proxyStr = "hysteria://" + shareLinkHost(hostname) + ":" + port +
                   joinShareQuery(query) + "#" + urlEncode(remark);
      }
      break;
    case ProxyType::AnyTLS:
      if (!shadowrocket)
        continue;
      {
        std::string anytls_sni;
        bool allow_insecure = false;
        if (!anyTlsShareLinkFields(x, anytls_sni, allow_insecure)) {
          trace.reject(NodeReason::Options);
          continue;
        }
        std::vector<std::string> query;
        appendShareQuery(query, "sni", anytls_sni);
        if (allow_insecure)
          appendShareQuery(query, "insecure", "1");
        proxyStr = "anytls://" + urlEncode(password) + "@" +
                   shareLinkHost(hostname) + ":" + port + "/" +
                   joinShareQuery(query) + "#" + urlEncode(remark);
      }
      break;
    case ProxyType::Mieru:
      if (!shadowrocket)
        continue;
      if (x.MieruSourceId.empty()) {
        trace.reject(NodeReason::Missing);
        continue;
      }
      {
        auto group_it = mieru_groups.find(x.MieruSourceId);
        if (group_it == mieru_groups.end())
          continue;
        ShadowrocketMieruGroup &group = group_it->second;
        if (!group.built) {
          group.built = true;
          group.valid =
              buildShadowrocketMieruGroup(group.members, group.link);
        }
        if (!group.valid) {
          trace.reject(NodeReason::Options);
          continue;
        }
        // Count every represented binding even though the URI is written once.
        if (group.members.size() > 1)
          mapping = NodeReason::MieruGroup;
        if (group.written) {
          generation_tracker.markEmitted(NodeDecision::ServerSide, mapping);
          continue;
        }
        group.written = true;
        proxyStr = group.link;
      }
      break;
    case ProxyType::VLESS:
      if (!vless)
        continue;
      {
        std::vector<std::string> query;
        appendShareQuery(query, "encryption",
                         x.Encryption.empty() ? "none" : x.Encryption);
        appendShareQuery(query, "security",
                         !pbk.empty() ? "reality" : tls);
        appendShareQuery(query, "flow", flow);
        appendShareQuery(query, "pbk", pbk);
        appendShareQuery(query, "sid", sid);
        appendShareQuery(query, "fp", fp);
        appendShareQuery(query, "packet-encoding", packet_encoding);
        if (x.AllowInsecure.get())
          appendShareQuery(query, "insecure", "1");
        if (!alpns.empty())
          appendShareQuery(query, "alpn", join(alpns, ","));
        appendShareQuery(query, "sni", sni);
        appendShareQuery(query, "type", transproto);
        appendVlessTransportQuery(x, query);
        for (const char *key : {"fm", "ech", "pcs", "vcn", "pqv", "spx"})
          appendShareQuery(query, key, xrayLinkOption(x, key));
        proxyStr = "vless://" +
                   (id.empty() ? "00000000-0000-0000-0000-000000000000" : id) +
                   "@" + shareLinkHost(hostname) + ":" + port +
                   joinShareQuery(query) + "#" + urlEncode(remark);
      }
      break;
    case ProxyType::Trojan:
      if (!trojan)
        continue;
      {
        std::vector<std::string> query;
        appendShareQuery(query, "security", tls.empty() ? "tls" : tls);
        appendShareQuery(query, "allowInsecure",
                         x.AllowInsecure.get() ? "1" : "0");
        if (x.AllowInsecure.get())
          appendShareQuery(query, "insecure", "1");
        appendShareQuery(query, "sni", trojanServerName(x));
        appendShareQuery(query, "fp", fp);
        appendShareQuery(query, "pbk", x.PublicKey);
        appendShareQuery(query, "sid", x.ShortId);
        if (!alpns.empty())
          appendShareQuery(query, "alpn", join(alpns, ","));
        appendShareQuery(query, "type", transproto);
        appendTrojanTransportQuery(x, query);
        for (const char *key : {"fm", "ech", "pcs", "vcn"})
          appendShareQuery(query, key, xrayLinkOption(x, key));
        proxyStr = "trojan://" + urlEncode(password) + "@" +
                   shareLinkHost(hostname) + ":" + port +
                   joinShareQuery(query) + "#" + urlEncode(remark);
      }
      break;
    default:
      continue;
    }
    append_link(proxyStr);
    append_link("\n");
    if (mapping == NodeReason::None)
      generation_tracker.markEmitted();
    else
      generation_tracker.markEmitted(mapping == NodeReason::MieruGroup
                                         ? NodeDecision::ServerSide : NodeDecision::Equivalent,
                                     mapping);
  }

  if (ext.nodelist)
    return plain_links->release();
  return encoded_links->release();
}

} // namespace

std::string proxyToSingle(const std::vector<Proxy> &nodes,
                          SingleLinkTypes types,
                          extra_settings &ext, size_t max_output_bytes) {
  return generateSingle(nodes, types, ext, max_output_bytes, subscription::ExportPlan::unplanned());
}

std::string generateSingle(const std::vector<Proxy> &nodes, SingleLinkTypes types,
                           extra_settings &ext, size_t max_output_bytes,
                           const subscription::ExportPlan &plan) {
  return proxyToSingleProfile(nodes, legacySingleLinkProfile(types), ext,
                              max_output_bytes, plan);
}

std::string proxyToShadowrocket(const std::vector<Proxy> &nodes,
                                extra_settings &ext,
                                size_t max_output_bytes) {
  return generateShadowrocket(nodes, ext, max_output_bytes, subscription::ExportPlan::unplanned());
}

std::string generateShadowrocket(const std::vector<Proxy> &nodes,
                                 extra_settings &ext, size_t max_output_bytes,
                                 const subscription::ExportPlan &plan) {
  return proxyToSingleProfile(nodes, kShadowrocketSingleLinkProfile, ext,
                              max_output_bytes, plan);
}

std::string proxyToSSSub(std::string base_conf, std::vector<Proxy> &nodes,
                         extra_settings &ext, size_t max_output_bytes) {
  return generateSSSub(std::move(base_conf), nodes, ext, max_output_bytes,
                       subscription::ExportPlan::unplanned());
}

std::string generateSSSub(std::string base_conf, std::vector<Proxy> &nodes,
                          extra_settings &ext, size_t max_output_bytes,
                          const subscription::ExportPlan &plan) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  using namespace rapidjson_ext;
  rapidjson::Document base;

  auto &alloc = base.GetAllocator();

  base_conf = trimWhitespace(base_conf);
  if (base_conf.empty())
    base_conf = "{}";
  rapidjson::ParseResult result = base.Parse(base_conf.data());
  if (!result || !base.IsObject()) {
    writeLog(LOG_LEVEL_ERROR,
             std::string("SIP008 基础配置加载失败：") +
                 (result ? "root must be an object"
                         : rapidjson::GetParseError_En(result.Code())) +
                 " (" + std::to_string(result.Offset()) + ")");
    base.SetObject();
  }

  rapidjson::Value proxies(rapidjson::kArrayType);
  for (Proxy &x : nodes) {
    const auto trace = plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    std::string &remark = x.Remark;
    std::string &hostname = x.Hostname;
    std::string &password = x.Password;
    std::string &method = x.EncryptMethod;
    std::string &plugin = x.Plugin;
    std::string &pluginopts = x.PluginOption;
    std::string &protocol = x.Protocol;
    std::string &obfs = x.OBFS;

    switch (x.Type) {
    case ProxyType::Shadowsocks:
      if (plugin == "simple-obfs")
        plugin = "obfs-local";
      break;
    case ProxyType::ShadowsocksR:
      if (std::find(ss_ciphers.begin(), ss_ciphers.end(), method) ==
              ss_ciphers.end() ||
          protocol != "origin" || obfs != "plain") {
        trace.reject(protocol != "origin" || obfs != "plain"
                         ? NodeReason::Options : NodeReason::Cipher);
        continue;
      }
      break;
    default:
      continue;
    }
    rapidjson::Value proxy(rapidjson::kObjectType);
    proxy.CopyFrom(base, alloc) |
        AddMemberOrReplace(
            "remarks", rapidjson::Value(remark.c_str(), remark.size()), alloc) |
        AddMemberOrReplace("server",
                           rapidjson::Value(hostname.c_str(), hostname.size()),
                           alloc) |
        AddMemberOrReplace("server_port", rapidjson::Value(x.Port), alloc) |
        AddMemberOrReplace(
            "method", rapidjson::Value(method.c_str(), method.size()), alloc) |
        AddMemberOrReplace("password",
                           rapidjson::Value(password.c_str(), password.size()),
                           alloc) |
        AddMemberOrReplace(
            "plugin", rapidjson::Value(plugin.c_str(), plugin.size()), alloc) |
        AddMemberOrReplace(
            "plugin_opts",
            rapidjson::Value(pluginopts.c_str(), pluginopts.size()), alloc);
    proxies.PushBack(proxy, alloc);
    if (x.Type == ProxyType::ShadowsocksR)
      generation_tracker.markEmitted(NodeDecision::Equivalent, NodeReason::SsrToSs);
    else
      generation_tracker.markEmitted();
  }
  return proxies | SerializeObject(max_output_bytes);
}

std::string proxyToSSD(std::vector<Proxy> &nodes, std::string &group,
                       std::string &userinfo, extra_settings &ext,
                       size_t max_output_bytes) {
  return generateSSD(nodes, group, userinfo, ext, max_output_bytes,
                     subscription::ExportPlan::unplanned());
}

std::string generateSSD(std::vector<Proxy> &nodes, std::string &group,
                        std::string &userinfo, extra_settings &ext,
                        size_t max_output_bytes, const subscription::ExportPlan &plan) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  // The ssd:// prefix counts toward the limit but stays outside the Base64 data.
  Base64OutputSink encoded(max_output_bytes);
  encoded.prepend("ssd://");
  rapidjson::Writer<Base64OutputSink> writer(encoded);
  int index = 0;

  if (group.empty())
    group = "SSD";

  writer.StartObject();
  writer.Key("airport");
  writer.String(group.data());
  writer.Key("port");
  writer.Int(1);
  writer.Key("encryption");
  writer.String("aes-128-gcm");
  writer.Key("password");
  writer.String("password");
  if (!userinfo.empty()) {
    // Subscription headers report bytes while SSD traffic fields use GiB.
    const auto fields = parseSubscriptionUserInfoFields(userinfo);
    double used = (to_number(fields.upload, 0.0) +
                   to_number(fields.download, 0.0)) /
                  std::pow(1024, 3) * 1.0,
           tot = to_number(fields.total, 0.0) / std::pow(1024, 3) * 1.0;
    writer.Key("traffic_used");
    writer.Double(used);
    writer.Key("traffic_total");
    writer.Double(tot);
    const auto expiry = to_number<time_t>(fields.expire, 0);
    char buffer[30];
    struct tm dt;
    if (expiry > 0 && localtime_r(&expiry, &dt) &&
        strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &dt)) {
      writer.Key("expiry");
      writer.String(buffer);
    }
  }
  writer.Key("servers");
  writer.StartArray();

  for (Proxy &x : nodes) {
    const auto trace = plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    std::string &hostname = x.Hostname, &password = x.Password,
                &method = x.EncryptMethod, &plugin = x.Plugin,
                &pluginopts = x.PluginOption, &protocol = x.Protocol,
                &obfs = x.OBFS;

    switch (x.Type) {
    case ProxyType::Shadowsocks:
      if (plugin == "obfs-local")
        plugin = "simple-obfs";
      writer.StartObject();
      writer.Key("server");
      writer.String(hostname.data());
      writer.Key("port");
      writer.Int(x.Port);
      writer.Key("encryption");
      writer.String(method.data());
      writer.Key("password");
      writer.String(password.data());
      writer.Key("plugin");
      writer.String(plugin.data());
      writer.Key("plugin_options");
      writer.String(pluginopts.data());
      writer.Key("remarks");
      writer.String(x.Remark.data());
      writer.Key("id");
      writer.Int(index);
      writer.EndObject();
      break;
    case ProxyType::ShadowsocksR:
      // SSD has no SSR protocol or obfuscation fields. Only plain SS fits.
      if (std::count(ss_ciphers.begin(), ss_ciphers.end(), method) > 0 &&
          protocol == "origin" && obfs == "plain") {
        writer.StartObject();
        writer.Key("server");
        writer.String(hostname.data());
        writer.Key("port");
        writer.Int(x.Port);
        writer.Key("encryption");
        writer.String(method.data());
        writer.Key("password");
        writer.String(password.data());
        writer.Key("remarks");
        writer.String(x.Remark.data());
        writer.Key("id");
        writer.Int(index);
        writer.EndObject();
        break;
      } else {
        trace.reject(protocol != "origin" || obfs != "plain"
                         ? NodeReason::Options : NodeReason::Cipher);
        continue;
      }
    default:
      continue;
    }
    // Keep IDs contiguous when unsupported entries are skipped.
    index++;
    if (x.Type == ProxyType::ShadowsocksR)
      generation_tracker.markEmitted(NodeDecision::Equivalent, NodeReason::SsrToSs);
    else
      generation_tracker.markEmitted();
  }
  writer.EndArray();
  writer.EndObject();
  return encoded.release();
}
