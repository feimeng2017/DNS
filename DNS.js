// 分流修订版 2026-12-31：BT/P2P 客户端直连；普通下载按目标；国内 UDP 优先体验。
// Google / YouTube 独立选择线路或落地。无需给普通下载器设置整进程直连。
// 专用 BT 进程的业务连接（包括 tracker 和更新）直连。DNS 上游仍由 DNS 策略和 Fake-IP 路径决定。
// 混合下载器须单独按用途核对。
// 仅对国内规则之后的海外 UDP 443/8443 保留原版抑制，可将开关改为 false。
var blockForeignQuic = true;
// 2027-01-02 微信服务号兼容测试：只补充指定微信域名的直连和 DNS；不改原有全局分流。
var wechatRealIP = true; // false：仅取消微信 Fake-IP 豁免，专用直连和 DNS 保留
var wechatDirectDomains = [
  "weixin.qq.com", "wx.qq.com", "wxs.qq.com", "servicewechat.com",
  "weixinbridge.com", "mmbiz.qpic.cn", "mmbiz.qlogo.cn", "wx.gtimg.com"
];
var btDirectProcesses = [
  "qbittorrent.exe",
  "qbittorrent-nox.exe",
  "BitComet.exe",
  "BitComet_x64.exe",
  "Transmission.exe",
  "uTorrent.exe",
  "WebTorrent.exe",
  "Tixati.exe",
  "Deluge.exe",
  "BiglyBT.exe",
  "qbittorrent",
  "qbittorrent-nox",
  "BitComet",
  "Transmission",
  "transmission-gtk",
  "transmission-qt",
  "transmission-daemon",
  "uTorrent",
  "WebTorrent",
  "Tixati",
  "deluge",
  "deluged",
  "BiglyBT",
  "org.proninyaroslav.libretorrent",
  "com.utorrent.client",
  "com.bittorrent.client"
];
var videoExtra = ["twitch.tv","ttvnw.net","jtvnw.net","twitchcdn.net"];
var googleThirdParty = ["recaptcha.net","firebaseio.com","firebaseapp.com","firebaseappcheck.googleapis.com","identitytoolkit.googleapis.com","securetoken.googleapis.com"];
var googleEssential = ["accounts.google.com","oauth2.googleapis.com","googleapis.cn","gvt1.com","gvt2.com","gvt3.com","xn--ngstr-lra8j.com","gemini.google.com"];
function buildProcessRules(list,target) { return list.map(function(p){return "PROCESS-NAME,"+p+","+target;}); }
function isChainName(name) { return /^\[链式\](?:\s|$)/.test(name); }
var ruleProviders = {
  "Telegram": {
    "type": "http",
    "format": "yaml",
    "interval": 86400,
    "behavior": "classical",
    "proxy": "国外代理",
    "url": "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Telegram/Telegram_No_Resolve.yaml",
    "path": "./ruleset/blackmatrix7/Telegram.yaml"
  }
};

var snifferConfig = {
  "enable": true,
  "force-dns-mapping": true,
  "parse-pure-ip": true,
  "override-destination": true,
  "sniff": {
    "HTTP": {
      "ports": [80, "8080-8880"],
      "override-destination": true
    },
    "TLS": {
      "ports": [443, 8443],
      "override-destination": true
    },
    "QUIC": {
      "ports": [443, 8443],
      "override-destination": true
    }
  },
  "skip-domain": [
    "Mijia Cloud",
    "+.push.apple.com"
  ]
};

// 境外 DoH 使用 IP 端点，并固定经国外代理连接。
var foreignDns = [
  "https://1.1.1.1/dns-query#国外代理",
  "https://8.8.8.8/dns-query#国外代理"
];

// 国内 DoH 使用官方 IPv4 端点（证书 SAN 均含对应 IP），免去明文 53 引导与物理网卡 IPv6 依赖。
var directDns = [
  "https://223.5.5.5/dns-query",
  "https://1.12.12.12/dns-query"
];

// 用于 nameserver-policy：显式标注 #DIRECT，在 respect-rules: true 下直接出站不回查路由规则表。
var directPolicyDns = [
  "https://223.5.5.5/dns-query#DIRECT",
  "https://1.12.12.12/dns-query#DIRECT"
];

var dnsConfig = {
  "enable": true,
  "ipv6": true,
  "cache-algorithm": "arc",
  "respect-rules": true,
  "direct-nameserver-follow-policy": true,
  "use-hosts": true,
  "use-system-hosts": false,
  "enhanced-mode": "fake-ip",
  "fake-ip-range": "198.18.0.1/16",
  // 若自定义 VPN 地址，请确保它与下面的 Fake-IP 地址池不重叠。
  "fake-ip-range6": "2001:2:0:1::1/64",
  "fake-ip-filter-mode": "blacklist",
  "fake-ip-filter": [
    "geosite:private",
    "+.lan",
    "+.local",
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "+.market.xiaomi.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "time.*.com",
    "time.*.gov",
    "time.*.apple.com",
    "time1.cloud.tencent.com",
    "+.ntp.org.cn",
    "+.pool.ntp.org"
  ],
  // 外部解析使用 IPv4 地址的 DoH，私有域名按下方策略交给系统。
  "default-nameserver": directDns.slice(),
  "direct-nameserver": directDns.slice(),
  "nameserver": foreignDns.slice(),
  "nameserver-policy": {
    "geosite:private": [
      "system"
    ],
    "+.googleapis.cn": foreignDns.slice(),
    "geosite:apple-cn": directPolicyDns.slice(),
    "geosite:microsoft@cn": directPolicyDns.slice(),
    "geosite:cn": directPolicyDns.slice()
  },
  "proxy-server-nameserver": directDns.slice()
};

// Mihomo 沿用原版 mixed，Concord 使用其内置网络栈。
var tunConfig = {
  "stack": "mixed",
  "enable": true,
  "dns-hijack": ["any:53", "tcp://any:53"],
  "auto-route": true,
  "auto-detect-interface": true,
  "strict-route": true,
  "route-exclude-address": [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8"
  ]
};

var rules = [].concat(
  [
  "IP-CIDR,0.0.0.0/8,国内直连,no-resolve",
  "IP-CIDR,10.0.0.0/8,国内直连,no-resolve",
  "IP-CIDR,100.64.0.0/10,国内直连,no-resolve",
  "IP-CIDR,127.0.0.0/8,国内直连,no-resolve",
  "IP-CIDR,169.254.0.0/16,国内直连,no-resolve",
  "IP-CIDR,172.16.0.0/12,国内直连,no-resolve",
  "IP-CIDR,192.168.0.0/16,国内直连,no-resolve",
  "IP-CIDR,224.0.0.0/4,国内直连,no-resolve",
  "IP-CIDR,240.0.0.0/4,国内直连,no-resolve",
  "IP-CIDR6,::/128,国内直连,no-resolve",
  "IP-CIDR6,::1/128,国内直连,no-resolve",
  "IP-CIDR6,fc00::/7,国内直连,no-resolve",
  "IP-CIDR6,fe80::/10,国内直连,no-resolve",
  "IP-CIDR6,fec0::/10,国内直连,no-resolve",
  "IP-CIDR6,ff00::/8,国内直连,no-resolve"
],
  buildProcessRules(btDirectProcesses,"国内直连"),
  // 服务优先于 cn/GEOIP，防止 Google 中国域名和 YouTube 交叉分类被直连。
  sbServiceRules(),
  // 精确微信域名优先直连（TCP/UDP），置于通用 QUIC 拒绝与国内外分类之前。
  wechatDirectDomains.map(function(domain){return "DOMAIN-SUFFIX,"+domain+",国内直连";}),
  [
    "GEOSITE,apple-cn,国内直连",
    "GEOSITE,microsoft@cn,国内直连",
    "DOMAIN-SUFFIX,cn.pool.ntp.org,国内直连",
    // 国内 UDP 包括 STUN、QUIC、853：不再为防泄漏牺牲国内实时业务。
    "AND,((NETWORK,udp),(GEOSITE,cn)),国内直连",
    "AND,((NETWORK,udp),(GEOIP,CN)),国内直连"
  ],
  blockForeignQuic ? [
    "AND,((NETWORK,udp),(DST-PORT,443)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,8443)),REJECT"
  ] : [],
  [
    // 下方 UDP REJECT 是代理不支持 UDP 时的兜底；不代表禁止该服务全部 UDP。
    "RULE-SET,Telegram,国外代理",
    "AND,((NETWORK,udp),(RULE-SET,Telegram)),REJECT",
    "GEOSITE,geolocation-!cn,国外代理",
    "AND,((NETWORK,udp),(GEOSITE,geolocation-!cn)),REJECT",
    // 普通下载器、浏览器和程序共用目标分流；未知国外纯 IP 也不会被进程白名单直连。
    "GEOSITE,cn,国内直连",
    "GEOIP,CN,国内直连",
    "NETWORK,tcp,国外代理",
    "NETWORK,udp,国外代理",
    "MATCH,REJECT"
  ]
);


function mergeOptions(base, extra) {
  var result = {}, k;
  for (k in base) if (Object.prototype.hasOwnProperty.call(base, k)) result[k] = base[k];
  for (k in extra) if (Object.prototype.hasOwnProperty.call(extra, k)) result[k] = extra[k];
  return result;
}
function sbServiceRules() {
  var list = [];
  function push(kind, value, group) {
    if (blockForeignQuic) {
      list.push("AND,((NETWORK,udp),(DST-PORT,443),(" + kind + "," + value + ")),REJECT");
      list.push("AND,((NETWORK,udp),(DST-PORT,8443),(" + kind + "," + value + ")),REJECT");
    }
    // 先使用代理；其不支持 UDP 时，才继续匹配紧随其后的全 UDP REJECT 兜底。
    list.push(kind + "," + value + "," + group);
    list.push("AND,((NETWORK,udp),(" + kind + "," + value + ")),REJECT");
  }
  function domains(dom, dest) {
    for (var i = 0; i < dom.length; ++i) push("DOMAIN-SUFFIX", dom[i], dest);
  }
  domains(googleThirdParty, "Google服务");
  domains(videoExtra, "国外代理");
  push("GEOSITE", "youtube", "YouTube");
  push("GEOSITE", "netflix", "国外代理");
  domains(googleEssential, "Google服务");
  push("GEOSITE", "google", "Google服务");
  return list;
}
function sbDns(group) {
  return ["https://1.1.1.1/dns-query#" + group,"https://8.8.8.8/dns-query#" + group];
}
function main(config) {
  if (!config || typeof config !== "object" || Array.isArray(config))
    throw new Error("未收到 Clash 配置。请先导入原版 /clash2 或双机 /all 订阅。");
  var normal = [], chain = [], list = config.proxies;
  var providers = config["proxy-providers"];
  if (providers != null && (typeof providers !== "object" || Array.isArray(providers)))
    throw new Error("proxy-providers 格式不正确。单机请使用原版 /clash2 订阅。");
  var sources = providers ? Object.keys(providers) : [];
  // 逐条校验，避免 null 的 TypeError，以及字符串/数组被错误地当作 provider。
  for (var pi = 0; pi < sources.length; pi++) {
    var providerName = sources[pi];
    var providerItem = providers[providerName];
    if (!providerItem || typeof providerItem !== "object" || Array.isArray(providerItem))
      throw new Error("proxy-providers[" + JSON.stringify(providerName) + "] 必须是配置对象，不能是 null、数组或基本类型。");
    if (providerItem.override != null && (typeof providerItem.override !== "object" || Array.isArray(providerItem.override)))
      throw new Error("proxy-providers[" + JSON.stringify(providerName) + "].override 必须是配置对象。");
  }

  // 原版 /clash 的 proxies: 可能在解析后变成 null、空数组或缺失。
  if (list == null) list = [];
  if (!Array.isArray(list)) throw new Error("proxies 需要是节点列表。请检查订阅格式。");
  if (!list.length && !sources.length)
    throw new Error("订阅没有节点或节点来源。请更新单机 /clash2 或双机 /all 订阅。");
  if (config.proxies == null) config.proxies = list;
  for (var j = 0; j < list.length; j++) {
    var p = list[j];
    if (!p || typeof p.name !== "string") throw new Error("节点名称缺失");
    // 原版会在 Reality 节点顶层附带关闭的 brutal-opts。只清理未启用的这项。
    if (p.type === "vless" && p["brutal-opts"] && p["brutal-opts"].enabled === false) {
      delete p["brutal-opts"];
    }
    // 贴合实际宽带上限（上传 100 Mbps / 下载 100 MB/s ≈ 800 Mbps），避免 Brutal 超速发包引发丢包拥塞。
    if (p.type === "hysteria2") {
      p.up = "100 Mbps";
      p.down = "800 Mbps";
    }
    if (isChainName(p.name)) chain.push(p.name);
    else normal.push(p.name);
  }
  // proxy-providers 里的节点由内核加载，上面的循环改不到，需用 override 设置带宽（仅 hysteria 类节点使用）。
  for (var s = 0; s < sources.length; s++) {
    var pv = providers[sources[s]];
    pv.override = mergeOptions(pv.override || {}, {up: "100 Mbps", down: "800 Mbps"});
  }
  function balance(name, items) {
    return {
      name: name, type: "load-balance", strategy: "round-robin",
      proxies: items, url: "https://www.google.com/generate_204",
      interval: 300, timeout: 3000, lazy: true, "max-failed-times": 3
    };
  }
  function select(name, items) {
    return {name:name, type:"select", proxies:items.slice(), "default-selected":items[0], "empty-fallback":"REJECT"};
  }
  var proxyGroups = [], exits = [];
  var hasLine = normal.length > 0 || sources.length > 0;
  var hasChain = chain.length > 0 || sources.length > 0;
  var chainPattern = "^\\[链式\\](?:\\s|$)";
  if (hasLine) {
    var line = balance("线路负载",normal);
    if (sources.length) { line.use=sources.slice(); line["exclude-filter"]=chainPattern; line["empty-fallback"]="REJECT"; }
    proxyGroups.push(line);
  }
  if (hasChain) {
    var landing = balance("落地负载",chain);
    if (sources.length) { landing.use=sources.slice(); landing.filter=chainPattern; landing["empty-fallback"]="REJECT"; }
    proxyGroups.push(landing);
  }
  // provider 内容由内核异步加载；无法预知是否有链式节点时优先线路，空组拒绝而不直连。
  if (chain.length) exits.push("落地负载");
  if (hasLine) exits.push("线路负载");
  if (hasChain && !chain.length) exits.push("落地负载");
  proxyGroups.push(select("国外代理",exits),select("YouTube",exits),select("Google服务",exits),select("国内直连",["DIRECT"]));
  // 同一脚本环境刷新订阅时，避免共用上次返回的可变配置。
  var dns = JSON.parse(JSON.stringify(dnsConfig));
  var pol = {"geosite:private":["system"]};
  dns["nameserver-policy"] = pol;
  pol["geosite:youtube"] = sbDns("YouTube");
  pol["geosite:netflix"] = sbDns("国外代理");
  pol["geosite:google"] = sbDns("Google服务");
  function setDns(doms,g) {
    for (var i=0;i<doms.length;i++) pol["+."+doms[i]]=sbDns(g);
  }
  setDns(googleThirdParty,"Google服务");
  setDns(googleEssential,"Google服务");
  setDns(videoExtra,"国外代理");
  // 与路由使用同一域名清单；在生成的 DNS 对象中补充国内 DoH 与可选 real-IP 例外。
  for (var w=0;w<wechatDirectDomains.length;w++) {
    var wechatPattern = "+."+wechatDirectDomains[w];
    pol[wechatPattern] = directPolicyDns.slice();
    if (wechatRealIP) dns["fake-ip-filter"].push(wechatPattern);
  }
  pol["+.cn.pool.ntp.org"] = directPolicyDns.slice();
  pol["geosite:apple-cn"] = directPolicyDns.slice();
  pol["geosite:microsoft@cn"] = directPolicyDns.slice();
  pol["geosite:cn"] = directPolicyDns.slice();
  config["mode"]="rule";
  config["ipv6"] = true;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";

  var existingTun = (config["tun"] && typeof config["tun"] === "object") ? config["tun"] : {};
  config["sniffer"] = JSON.parse(JSON.stringify(snifferConfig));
  config["dns"] = dns;
  config["tun"] = mergeOptions(existingTun, JSON.parse(JSON.stringify(tunConfig)));
  // 两个内核使用各自的虚拟地址默认值。移除订阅可能携带的旧版专用设置。
  delete config["tun"]["inet6-address"];
  delete config["tun"]["auto-redirect"];
  config["proxy-groups"] = proxyGroups;
  config["rule-providers"] = JSON.parse(JSON.stringify(ruleProviders));
  config["rules"] = rules.slice();

  config["geodata-mode"] = false;
  config["geodata-loader"] = "memconservative";
  config["geosite-matcher"] = "succinct";
  config["geo-auto-update"] = true;
  config["geo-update-interval"] = 720; // 720 小时 (30 天)
  config["geox-url"] = {
    "geoip": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
    "geosite": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
    "mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
    "asn": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
  };

  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true
  };

  return config;
}
