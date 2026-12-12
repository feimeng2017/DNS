// DNS.js 方案 A 完整优化版（国内 UDP 白名单制，不保留 NTP 123 直连）。
// 建议在 Windows 桌面浏览器配合方案 C（WebRtcLocalhostIpHandling = disable_non_proxied_udp）封堵本机公网 IPv6 host 候选。
// 基线要求：Mihomo v1.19.32+（推荐 v1.19.34+），请在客户端确认规则模式及 TUN 已启用。
// 版本依据：v1.19.27 (empty-fallback)、v1.19.28 (default-selected)、v1.19.29 (override-expr)、
//          v1.19.31 (stack: mips)、v1.19.32 (mips 设为默认并修复 UDP/ICMP 对齐)。
// 说明：保留第 1 层下载器/微信/游戏等直连例外；其余未入白名单的国内非标 UDP 均不直连。

var selectBaseOption = {
  "hidden": false
};

var loadBalanceBaseOption = {
  "interval": 120,
  "timeout": 5000,
  "url": "https://www.google.com/generate_204",
  "expected-status": 204,
  "lazy": true,
  "max-failed-times": 2,
  "hidden": false
};

// proxy-providers 缺省 UDP 补齐表达式（Mihomo v1.19.29+ override-expr）：
// 仅对未显式配置 udp（或 udp 为 null）的订阅节点补齐 udp: true，严格保留单节点显式声明的 udp: false。
var PROVIDER_UDP_FALLBACK_EXPR = "(select(.udp == null) | .udp) = true";

// 专用下载器进程白名单（仅匹配下载软件自身进程，不拦截浏览器网页；喜欢尝鲜新下载器时在此增删进程名即可）
var directDownloaderProcesses = [
  // --- Windows 下载器 / BT / 网盘客户端 ---
  "imFile.exe",
  "IDMan.exe",               // Internet Download Manager
  "Motrix.exe",              // Motrix
  "gopeed.exe",              // Gopeed
  "ABDownloadManager.exe",   // AB Download Manager
  "NeatDM.exe",              // Neat Download Manager
  "XDown.exe",               // XDown
  "fdm.exe",                 // Free Download Manager
  "aria2c.exe",              // Aria2
  "qbittorrent.exe",         // qBittorrent
  "qbittorrent-nox.exe",
  "BitComet.exe",            // 比特彗星
  "BitComet_x64.exe",
  "Transmission.exe",
  "uTorrent.exe",
  "WebTorrent.exe",
  "Tixati.exe",
  "Deluge.exe",
  "BiglyBT.exe",
  "Folx.exe",
  "Thunder.exe",             // 迅雷
  "NetTransport.exe",
  "DownloadService.exe",
  "baidunetdisk.exe",        // 百度网盘
  "Weiyun.exe",              // 微云
  "aDrive.exe",              // 阿里云盘
  "quarkpan.exe",            // 夸克网盘
  "115.exe",                 // 115 网盘
  "CloudDrive.exe",
  // --- macOS / Linux 同名无后缀兼容 ---
  "imFile", "Motrix", "gopeed", "fdm", "aria2c", "qbittorrent",
  "BitComet", "Transmission", "uTorrent", "WebTorrent", "Folx", "Thunder",
  // --- Android 下载器 / BT / 网盘包名 ---
  "com.xunlei.downloadprovider",        // 手机迅雷
  "com.baidu.netdisk",                  // 百度网盘
  "com.dv.adm",                         // ADM
  "com.dv.adm.pay",
  "idm.internet.download.manager",      // 1DM
  "idm.internet.download.manager.plus", // 1DM+
  "com.gopeed",                         // Gopeed
  "org.proninyaroslav.libretorrent",    // LibreTorrent
  "com.utorrent.client",
  "com.bittorrent.client"
];

function buildProcessRules(list, target) {
  var out = [];
  for (var i = 0; i < list.length; i++) {
    out.push("PROCESS-NAME," + list[i] + "," + target);
  }
  return out;
}

function appendDnsTag(list, tag) {
  var out = [];
  for (var i = 0; i < list.length; i++) {
    out.push(list[i] + tag);
  }
  return out;
}

function mergeOptions(base, extra) {
  var result = {};
  var key;
  for (key in base) {
    if (Object.prototype.hasOwnProperty.call(base, key)) {
      result[key] = base[key];
    }
  }
  for (key in extra) {
    if (Object.prototype.hasOwnProperty.call(extra, key)) {
      result[key] = extra[key];
    }
  }
  return result;
}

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

// 引导 DoH（专供 default-nameserver）：采用阿里双加密 IPv4 端点（证书 SAN 均含 223.5.5.5 与 223.6.6.6），
// 避免单点故障，且用于安全引导解析 doh.pub 等域名型 DoH，无需明文 53 引导。
var bootstrapDns = [
  "https://223.5.5.5/dns-query",
  "https://223.6.6.6/dns-query"
];

// 国内 DoH：保留阿里 IP 端点，DNSPod 按官方公告迁移至推荐域名 doh.pub（规避 1.12.12.12 裸 IP 证书到期/停维风险）。
var directDns = [
  "https://223.5.5.5/dns-query",
  "https://doh.pub/dns-query"
];

// 用于 nameserver-policy：由 directDns 自动派生并显式标注 #DIRECT，直接出站不回查路由规则表。
var directPolicyDns = appendDnsTag(directDns, "#DIRECT");

var dnsConfig = {
  "enable": true,
  "ipv6": true,
  "cache-algorithm": "arc",
  // 当前 nameserver 与 nameserver-policy 均已显式指定 #出口 或 system（且 default/direct/proxy-server-nameserver
  // 在内核源码中不受 respect-rules 影响）；保留此项作为日后新增无标签上游时的路由安全阀。
  "respect-rules": true,
  // 建议保留：确保直连的 geosite:private（内网/NAS/公司域名）继承走 system DNS，而非发往公网 DoH。
  "direct-nameserver-follow-policy": true,
  "use-hosts": true,
  "use-system-hosts": false,
  "enhanced-mode": "fake-ip",
  "fake-ip-range": "198.18.0.1/16",
  // 与 tun.inet6-address (2001:2::1/126) 错开，同属 RFC 5180 (2001:2::/48) 且互不重叠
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
  // 引导仅使用双加密 IP 上游。geosite:private 仍交给 system 解析，可能涉及局域网明文 53。
  "default-nameserver": bootstrapDns.slice(),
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

var tunConfig = {
  "enable": true,
  "stack": "mips",
  "inet6-address": ["2001:2::1/126"],
  "dns-hijack": ["any:53", "tcp://any:53"],
  "auto-route": true,
  "auto-redirect": false,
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
    // 局域网/私有与保留地址硬 DIRECT：用于显式代理端口入站及规则兜底；
    // TUN route-exclude-address 另在 OS 路由层一一对应排除
    "IP-CIDR,0.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR,240.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR6,::/128,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "IP-CIDR6,fec0::/10,DIRECT,no-resolve",
    "IP-CIDR6,ff00::/8,DIRECT,no-resolve",

    // 基础必要国外代理服务（附相邻 UDP REJECT：防止单节点声明不支持 UDP 时穿透至第 1 层进程直连）
    "DOMAIN-SUFFIX,googleapis.cn,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,googleapis.cn)),REJECT",
    "DOMAIN-SUFFIX,gvt1.com,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,gvt1.com)),REJECT",
    "DOMAIN-SUFFIX,gvt2.com,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,gvt2.com)),REJECT",
    "DOMAIN-SUFFIX,gvt3.com,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,gvt3.com)),REJECT",
    "DOMAIN-SUFFIX,xn--ngstr-lra8j.com,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,xn--ngstr-lra8j.com)),REJECT"
  ],

  // ================= 1. 进程与应用特权白名单层（允许直连 TCP 与 UDP） =================
  // 日后若新装需要直连 UDP 的国服 P2P 游戏、远控软件或国内会议软件，将进程名/包名增补至此处。
  // 1a. 专用下载器进程直连（不干扰浏览器网页下载的国内外分流判断）
  buildProcessRules(directDownloaderProcesses, "国内直连"),

  [
    // 1b. P2P 游戏与桌面/移动端核心实时通讯（保障语音/视频/对局 STUN 与媒体流统一走国内直连）
    "PROCESS-NAME,heroes.exe,国内直连",          // 洛奇英雄传 (核心对局/动态 P2P 房主 UDP 直连)
    "PROCESS-NAME,Weixin.exe,国内直连",          // 微信 4.0+ 新架构主进程
    "PROCESS-NAME,WeChat.exe,国内直连",          // 微信 3.x 旧版及国际版桌面进程
    "PROCESS-NAME,QQ.exe,国内直连",
    "PROCESS-NAME,WXWork.exe,国内直连",          // 企业微信
    "PROCESS-NAME,wemeetapp.exe,国内直连",       // 腾讯会议
    "PROCESS-NAME,wemeet_room.exe,国内直连",     // 腾讯会议分室
    "PROCESS-NAME,com.tencent.mm,国内直连",      // Android 微信 / WeChat (Google Play)
    "PROCESS-NAME,com.tencent.mobileqq,国内直连",// Android QQ
    "PROCESS-NAME,com.tencent.wework,国内直连",  // Android 企业微信
    "PROCESS-NAME,com.tencent.wemeet.app,国内直连", // Android 腾讯会议

    // ================= 1c. 阻断 DoT / DoQ (TCP/UDP 853) 绕过 dns-hijack =================
    // 仅拒绝走到本条的 TCP/UDP 853，无法覆盖 DoH 443，也不保证严格加密客户端会回退。
    "DST-PORT,853,REJECT",

    // ================= 2. STUN / TURN 高优先级捕获层（同时覆盖 TCP/UDP，附 UDP REJECT 防穿透） =================
    // 捕获浏览器及非特权应用的 STUN/TURN（含 TURN-over-TCP/TLS 3478/5349）；单节点不支持 UDP 时相邻 REJECT 防穿透
    "GEOSITE,category-stun,国外代理",
    "AND,((NETWORK,udp),(GEOSITE,category-stun)),REJECT",
    "DOMAIN-KEYWORD,stun,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-KEYWORD,stun)),REJECT",
    "DST-PORT,3478,国外代理",
    "AND,((NETWORK,udp),(DST-PORT,3478)),REJECT",
    "DST-PORT,5349,国外代理",
    "AND,((NETWORK,udp),(DST-PORT,5349)),REJECT",
    "DST-PORT,19302-19309,国外代理",
    "AND,((NETWORK,udp),(DST-PORT,19302-19309)),REJECT",

    // ================= 3. 已知国内域名 UDP 443/8443 抑制（零 DNS 解析，必须保留） =================
    // 阻止国内网站及苹果/微软国内 CDN 的 HTTP/3 QUIC 落入第 7 层绕道 VPS，迫使客户端退回国内高速 TCP 直连
    "AND,((NETWORK,udp),(DST-PORT,443),(GEOSITE,apple-cn)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,8443),(GEOSITE,apple-cn)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,443),(GEOSITE,microsoft@cn)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,8443),(GEOSITE,microsoft@cn)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,443),(GEOSITE,cn)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,8443),(GEOSITE,cn)),REJECT",

    // ================= 3b. 苹果/微软国内集合 TCP 直连（置前避免被第 4 层 geolocation-!cn 后缀遮蔽） =================
    // 仅放行 TCP；对应非标 UDP 向下落入第 7 层走国外代理/拒绝
    "AND,((NETWORK,tcp),(GEOSITE,apple-cn)),国内直连",
    "AND,((NETWORK,tcp),(GEOSITE,microsoft@cn)),国内直连",

    // ================= 4. 海外域名与规则集优先分流（浏览器下载海外资源直接走此层） =================
    "RULE-SET,Telegram,国外代理",
    "AND,((NETWORK,udp),(RULE-SET,Telegram)),REJECT",
    "GEOSITE,geolocation-!cn,国外代理",
    "AND,((NETWORK,udp),(GEOSITE,geolocation-!cn)),REJECT",

    // ================= 5. 未知域名/纯 IP 的国内 UDP 443/8443 抑制（必须保留） =================
    // 置于 geolocation-!cn 之后：阻断未收录国内 CDN 站点的 HTTP/3 QUIC 绕道 VPS，迫使其退回第 6 层国内 TCP 直连。
    // 注：GEOIP 对域名请求可能触发 DNS 解析；第 1 层白名单进程不受此限。
    "AND,((NETWORK,udp),(DST-PORT,443),(GEOIP,CN)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,8443),(GEOIP,CN)),REJECT",

    // ================= 6. 国内常规域名与 IP 直连（方案 A：仅放行 TCP，彻底封堵未知进程国内非标 UDP） =================
    // 所有未入第 1 层白名单的国内非标 UDP（含无法识别进程、列表外浏览器、iOS、以及国内 NTP UDP 123）均跳过本层，
    // 统一落入第 7 层走国外代理（若单节点声明不支持 UDP 则 REJECT），不再依赖进程识别防泄露。
    "AND,((NETWORK,tcp),(GEOSITE,cn)),国内直连",
    "AND,((NETWORK,tcp),(GEOIP,CN)),国内直连",

    // ================= 7. 最终兜底出站 =================
    // 剩余全部 UDP（含境外 UDP 及未入白名单的国内非标 UDP）优先走国外代理；单节点声明不支持 UDP 时明确 REJECT，
    // 避免 MATCH 跳过后内核静默回退 DIRECT。
    // 注意：当国外代理选中“国外负载均衡”时，LoadBalance.SupportUDP() 恒返回 !disableUDP (true)，不会触发相邻 REJECT，
    // 哈希落到 udp: false 节点时将直接转发报错（不会泄露回 DIRECT）。最后保留 MATCH 兼容客户端。
    "NETWORK,udp,国外代理",
    "NETWORK,udp,REJECT",
    "MATCH,国外代理"
  ]
);

function main(config) {
  var hasProxies = Boolean(config && config.proxies && Array.isArray(config.proxies) && config.proxies.length > 0);
  var hasProviders = Boolean(
    config &&
    typeof config["proxy-providers"] === "object" &&
    config["proxy-providers"] !== null &&
    !Array.isArray(config["proxy-providers"]) &&
    Object.keys(config["proxy-providers"]).length > 0
  );

  if (!hasProxies && !hasProviders) {
    throw new Error("配置文件中未找到任何代理节点或订阅源 (proxies / proxy-providers)");
  }

  // 兜底补齐 1：仅在常规 proxies 节点未显式配置 udp 字段时默认开启 UDP；尊重已明确声明 udp: false 的节点
  if (hasProxies) {
    for (var j = 0; j < config.proxies.length; j++) {
      var proxy = config.proxies[j];
      if (proxy && typeof proxy === "object" && typeof proxy.udp === "undefined") {
        proxy.udp = true;
      }
    }
  }

  // 兜底补齐 2：对 proxy-providers 不再注入会强制覆盖单节点的 override.udp: true；
  // 改为在未显式配置 override.udp 时追加 Mihomo v1.19.29+ 的 override-expr 条件表达式，
  // 仅给订阅中漏写 udp 的节点补 true，同时完整保留单节点自带的 udp: false（支持重复调用幂等）。
  if (hasProviders) {
    var providers = config["proxy-providers"];
    var providerKeys = Object.keys(providers);
    for (var i = 0; i < providerKeys.length; i++) {
      var pName = providerKeys[i];
      var provider = providers[pName];
      if (provider && typeof provider === "object" && !Array.isArray(provider)) {
        var existingOverride = (provider.override && typeof provider.override === "object" && !Array.isArray(provider.override))
          ? provider.override
          : {};
        if (typeof existingOverride.udp === "undefined") {
          var existingExprs = Array.isArray(existingOverride["override-expr"])
            ? existingOverride["override-expr"].slice()
            : [];
          if (existingExprs.indexOf(PROVIDER_UDP_FALLBACK_EXPR) === -1) {
            existingExprs.push(PROVIDER_UDP_FALLBACK_EXPR);
          }
          provider.override = mergeOptions(existingOverride, {
            "override-expr": existingExprs
          });
        }
      }
    }
  }

  var groupLoadBalance = mergeOptions(loadBalanceBaseOption, {
    "name": "国外负载均衡",
    "type": "load-balance",
    "strategy": "consistent-hashing",
    "include-all": true,
    "exclude-filter": "官网|套餐|流量|异常|剩余",
    "empty-fallback": "REJECT",
    "icon": "https://fastly.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons/adjust.svg"
  });

  var groupProxy = mergeOptions(selectBaseOption, {
    "name": "国外代理",
    "type": "select",
    "proxies": ["国外负载均衡"],
    "include-all": true,
    "exclude-filter": "官网|套餐|流量|异常|剩余",
    "empty-fallback": "REJECT",
    "url": "https://www.google.com/generate_204",
    "timeout": 3000,
    "expected-status": 204,
    "icon": "https://fastly.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons/adjust.svg"
  });

  // 注意：国内直连默认选择 DIRECT；若手动切为国外代理且所选单节点不支持 UDP，第 1/6 层无配对 UDP REJECT。
  var groupDirect = mergeOptions(selectBaseOption, {
    "name": "国内直连",
    "type": "select",
    "proxies": ["DIRECT", "国外代理"],
    "default-selected": "DIRECT",
    "icon": "https://fastly.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons/link.svg"
  });

  var proxyGroups = [groupProxy, groupLoadBalance, groupDirect];

  config["ipv6"] = true;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";

  var existingTun = (config["tun"] && typeof config["tun"] === "object" && !Array.isArray(config["tun"])) ? config["tun"] : {};
  config["sniffer"] = snifferConfig;
  config["dns"] = dnsConfig;
  config["tun"] = mergeOptions(existingTun, tunConfig);
  config["proxy-groups"] = proxyGroups;
  config["rule-providers"] = ruleProviders;
  config["rules"] = rules;

  config["geodata-mode"] = false;
  config["geodata-loader"] = "memconservative";
  config["geosite-matcher"] = "succinct";
  config["geo-auto-update"] = true;
  config["geo-update-interval"] = 720; // 720 小时 (30 天)；若网络更新稳定可按需缩短为 168 (7 天)
  // 若本机可稳定直连 GitHub Releases，可自行去掉下方 4 个地址开头的 https://gh-proxy.com/ 前缀
  config["geox-url"] = {
    "geoip": "https://gh-proxy.com/https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
    "geosite": "https://gh-proxy.com/https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
    "mmdb": "https://gh-proxy.com/https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
    "asn": "https://gh-proxy.com/https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
  };

  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true
  };

  return config;
}
