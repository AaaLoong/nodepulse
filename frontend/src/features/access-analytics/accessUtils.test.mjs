import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { fmtDateTime } from "../../lib/format.ts";
import {
  buildAccessQueryParams,
  buildAccessStatusNotice,
  buildClientLookup,
  computeAppTrafficSegments,
  DEFAULT_ACCESS_FILTERS,
  filterAndPaginateApps,
  formatByteRate,
  formatLastSeenDisplay,
  formatNetworkLabel,
  formatOutboundLabel,
  formatRelativeLastSeen,
  formatRuleKindLabel,
  mergeInboundOptions,
  normalizeUnixTsSeconds,
  resolveClientFilterValue,
  sortAccessSources,
  sortAccessApps,
} from "./accessUtils.ts";

describe("accessUtils", () => {
  it("sorts full filtered application lists numerically before pagination, with stable ties", () => {
    const apps = Array.from({length: 21}, (_, i) => ({id: String(i).padStart(2,"0"), name: i<20?"Matched":"Other",up:i*1024,down:21-i,up_rate:21-i,down_rate:0,targets:21-i,connections:i,last_seen:1764212000000+i*1000}));
    for (const key of ["traffic","up","down","rate","targets","connections","last_seen"]) {
      const asc=sortAccessApps(apps,{key,direction:"asc"});
      const desc=sortAccessApps(apps,{key,direction:"desc"});
      assert.deepEqual(asc.map(a=>a.id),desc.map(a=>a.id).reverse());
    }
    const result=filterAndPaginateApps(apps,"Matched",1,15,{key:"up",direction:"desc"});
    assert.equal(result.items[0].id,"19");assert.equal(result.items.at(-1).id,"05");
    const tied=apps.map(a=>({...a,up:100,down:100}));
    assert.deepEqual(sortAccessApps(tied.slice().reverse(),{key:"traffic",direction:"asc"}).map(a=>a.id),tied.map(a=>a.id));
    assert.deepEqual(sortAccessApps(tied,{key:"traffic",direction:"desc"}).map(a=>a.id),tied.map(a=>a.id));
    assert.equal(apps[0].id,"00");
    const sameSecond=[{...apps[0],id:"a",last_seen:1764212000900},{...apps[0],id:"z",last_seen:1764212000100}];
    assert.deepEqual(sortAccessApps(sameSecond,{key:"last_seen",direction:"asc"}).map(a=>a.id),["z","a"]);
  });

  it("uses one floored unit at every relative-time boundary", () => {
    const now=1764212000;
    for(const [age,text] of [[0,"0 秒前"],[1,"1 秒前"],[59,"59 秒前"],[60,"1 分钟前"],[3599,"59 分钟前"],[3600,"1 小时前"],[86399,"23 小时前"],[86400,"1 天前"]]) assert.equal(formatRelativeLastSeen(now-age,now),text);
    assert.equal(formatRelativeLastSeen(1764212000900,1764212001000),"0 秒前");
    assert.equal(formatRelativeLastSeen(1764212000900,1764212060899),"59 秒前");
    assert.equal(formatRelativeLastSeen(1764212000900,1764212060900),"1 分钟前");
    assert.equal(formatLastSeenDisplay(1764212000900,1764212001,fmtDateTime).relativeText,"0 秒前");
  });
  it("builds query params matching legacy backend contract (client_id priority + email fallback)", () => {
    const withClientId = buildAccessQueryParams(
      {
        hours: "168",
        inbound: "in-443",
        client: "client:19",
        sourceIp: " 203.0.113.8 ",
        search: " github ",
      },
      true
    );
    assert.equal(withClientId.get("hours"), "168");
    assert.equal(withClientId.get("inbound"), "in-443");
    assert.equal(withClientId.get("client_id"), "19");
    assert.equal(withClientId.get("email"), null);
    assert.equal(withClientId.get("source_ip"), "203.0.113.8");
    assert.equal(withClientId.get("search"), "github");

    const withoutSource = buildAccessQueryParams(
      {
        ...DEFAULT_ACCESS_FILTERS,
        client: "legacy-user@node",
        sourceIp: "203.0.113.8",
      },
      false
    );
    assert.equal(withoutSource.get("hours"), "24");
    assert.equal(withoutSource.get("client_id"), null);
    assert.equal(withoutSource.get("email"), "legacy-user@node");
    assert.equal(withoutSource.get("source_ip"), null);
  });

  it("merges prop inbounds and API inbound_options without duplicates", () => {
    const merged = mergeInboundOptions(
      [
        {
          id: 1,
          tag: "vless-443",
          remark: "主节点",
          protocol: "vless-reality",
          listen: "0.0.0.0",
          port: 443,
          enabled: true,
          settings_json: "{}",
          total_up: 0,
          total_down: 0,
          version: 1,
        },
      ],
      [
        { tag: "vless-443", remark: "主节点-更新", port: 443 },
        { tag: "deleted-in", remark: "旧入站", port: 8443 },
      ]
    );
    assert.equal(merged.length, 2);
    assert.equal(merged[0].remark, "主节点-更新");
    assert.equal(merged[1].tag, "deleted-in");
  });

  it("indexes client identities and aliases and prioritizes stable client_id", () => {
    const clients = [
      { id: 5, name: "Phone", identity: "u5-current", aliases: ["u5-old-1", "u5-old-2"] },
      { name: "LegacyOnly", identity: "legacy@id" },
    ];
    const map = buildClientLookup(clients);
    assert.equal(resolveClientFilterValue(map.get("u5-old-2"), "u5-old-2"), "client:5");
    assert.equal(resolveClientFilterValue(map.get("legacy@id"), "legacy@id"), "legacy@id");
    assert.equal(resolveClientFilterValue(map.get("unmatched"), "unmatched"), "unmatched");
  });

  it("sorts access sources by traffic, rate, and recent activity", () => {
    const sources = [
      {
        source_ip: "192.0.2.1",
        location: "Tokyo",
        inbound_tags: [],
        emails: [],
        up: 100,
        down: 100,
        up_rate: 50,
        down_rate: 50,
        connections: 1,
        targets: 1,
        last_seen: 1000,
        recent_active: false,
      },
      {
        source_ip: "192.0.2.2",
        location: "Singapore",
        inbound_tags: [],
        emails: [],
        up: 50,
        down: 50,
        up_rate: 200,
        down_rate: 100,
        connections: 1,
        targets: 1,
        last_seen: 3000,
        recent_active: true,
      },
      {
        source_ip: "192.0.2.3",
        location: "HK",
        inbound_tags: [],
        emails: [],
        up: 500,
        down: 500,
        up_rate: 10,
        down_rate: 10,
        connections: 2,
        targets: 2,
        last_seen: 2000,
        recent_active: true,
      },
    ];
    assert.deepEqual(
      sortAccessSources(sources, "traffic").map((s) => s.source_ip),
      ["192.0.2.3", "192.0.2.1", "192.0.2.2"]
    );
    assert.deepEqual(
      sortAccessSources(sources, "rate").map((s) => s.source_ip),
      ["192.0.2.2", "192.0.2.1", "192.0.2.3"]
    );
    assert.deepEqual(
      sortAccessSources(sources, "recent").map((s) => s.source_ip),
      ["192.0.2.2", "192.0.2.3", "192.0.2.1"]
    );
  });

  it("filters applications locally and paginates 15 per page while keeping grandTotalBytes", () => {
    const apps = Array.from({ length: 20 }, (_, i) => ({
      id: `app-${i + 1}`,
      name: i < 17 ? `GitHub Service ${i + 1}` : `Video ${i + 1}`,
      up: 100,
      down: 200,
      up_rate: 1,
      down_rate: 2,
      connections: 1,
      targets: 1,
      last_seen: 1000,
      recent_active: i === 0,
    }));

    const page2 = filterAndPaginateApps(apps, "github", 2, 15);
    assert.equal(page2.filteredTotal, 17);
    assert.equal(page2.totalPages, 2);
    assert.equal(page2.page, 2);
    assert.equal(page2.items.length, 2);
    assert.equal(page2.grandTotalBytes, 20 * 300);

    const clamped = filterAndPaginateApps(apps, "video", 5, 15);
    assert.equal(clamped.page, 1);
    assert.equal(clamped.totalPages, 1);
    assert.equal(clamped.items.length, 3);
  });

  it("normalizes ms/sec timestamps, status notice with geo/overflow hints, and rule labels", () => {
    assert.equal(normalizeUnixTsSeconds(1764000000000), 1764000000);
    assert.equal(normalizeUnixTsSeconds(1764000000), 1764000000);

    const notice = buildAccessStatusNotice(
      {
        status: "stale",
        updated_at: 1764000000000,
        geo_ready: false,
        dropped: 4,
        corrupt: 1,
        totals: {
          up: 0,
          down: 0,
          up_rate: 0,
          down_rate: 0,
          connections: 0,
          source_count: 0,
          target_count: 0,
        },
        sources: [],
      },
      (sec) => `ts:${sec}`
    );
    assert.match(notice, /采集延迟/);
    assert.match(notice, /更新于 ts:1764000000/);
    assert.match(notice, /归属地数据库不可用/);
    assert.match(notice, /4 条容量溢出、1 条损坏记录/);

    assert.equal(formatNetworkLabel("tcp"), "可靠传输");
    assert.equal(formatNetworkLabel("udp"), "数据报");
    assert.equal(formatOutboundLabel("direct"), "直连");
    assert.equal(formatOutboundLabel("blocked"), "拦截");
    assert.equal(formatRuleKindLabel("domain"), "域名后缀");
    assert.equal(formatRuleKindLabel("full"), "完整域名");
    assert.equal(formatRuleKindLabel("regexp"), "正则规则");
    assert.equal(formatRuleKindLabel("cidr"), "地址网段");
  });

  it("formats byte rates in B/s family including decimals and zero handling", () => {
    assert.equal(formatByteRate(0), "0 B/s");
    assert.equal(formatByteRate(-12), "0 B/s");
    assert.equal(formatByteRate(null), "0 B/s");
    assert.equal(formatByteRate(Number.NaN), "0 B/s");
    assert.equal(formatByteRate(0.004), "< 0.01 B/s");
    assert.equal(formatByteRate(0.5), "0.50 B/s");
    assert.equal(formatByteRate(5.25), "5.25 B/s");
    assert.equal(formatByteRate(33.3), "33.3 B/s");
    assert.equal(formatByteRate(512), "512 B/s");
    assert.equal(formatByteRate(1536), "1.50 KB/s");
    assert.equal(formatByteRate(15 * 1024), "15.0 KB/s");
    assert.equal(formatByteRate(2.5 * 1024 * 1024), "2.50 MB/s");
  });

  it("formats last_seen relative times with ms/sec support, invalid fallback, future clamping, and Beijing title", () => {
    assert.equal(normalizeUnixTsSeconds(0), 0);
    assert.equal(normalizeUnixTsSeconds(-100), 0);
    assert.equal(normalizeUnixTsSeconds(Number.POSITIVE_INFINITY), 0);

    const nowSec = 1764212000;
    const nowMs = nowSec * 1000;

    assert.equal(formatRelativeLastSeen(0, nowSec), "暂无记录");
    assert.equal(formatRelativeLastSeen(null, nowSec), "暂无记录");
    assert.equal(formatRelativeLastSeen(-5, nowSec), "暂无记录");
    assert.equal(formatRelativeLastSeen(Number.NaN, nowSec), "暂无记录");

    // Future timestamps clamp to non-negative "0 秒前"
    assert.equal(formatRelativeLastSeen(nowSec + 120, nowSec), "0 秒前");
    assert.equal(formatRelativeLastSeen(nowMs + 45000, nowMs), "0 秒前");

    // Sec and ms equivalence across buckets
    assert.equal(formatRelativeLastSeen(nowSec - 3, nowSec), "3 秒前");
    assert.equal(formatRelativeLastSeen((nowSec - 25) * 1000, nowMs), "25 秒前");
    assert.equal(formatRelativeLastSeen(nowSec - 185, nowSec), "3 分钟前");
    assert.equal(formatRelativeLastSeen((nowSec - 7200) * 1000, nowMs), "2 小时前");
    assert.equal(formatRelativeLastSeen(nowSec - 172800, nowSec), "2 天前");

    const invalidDisplay = formatLastSeenDisplay(0, nowSec, fmtDateTime);
    assert.deepEqual(invalidDisplay, {
      relativeText: "暂无记录",
      exactTitle: "暂无记录",
      hasRecord: false,
    });

    const sampleTs = Math.floor(Date.parse("2026-11-27T10:30:15+08:00") / 1000);
    const validDisplay = formatLastSeenDisplay(sampleTs * 1000, sampleTs + 30, fmtDateTime);
    assert.equal(validDisplay.hasRecord, true);
    assert.equal(validDisplay.relativeText, "30 秒前");
    assert.equal(validDisplay.exactTitle, "北京时间 2026-11-27 10:30:15");
  });

  it("computes segmented up/down bar proportions without forced minimum width for zeros", () => {
    const empty = computeAppTrafficSegments(0, 0, 1000);
    assert.equal(empty.totalBytes, 0);
    assert.equal(empty.totalSharePct, 0);
    assert.equal(empty.upBarPct, 0);
    assert.equal(empty.downBarPct, 0);

    const downOnly = computeAppTrafficSegments(0, 500, 1000);
    assert.equal(downOnly.totalSharePct, 50);
    assert.equal(downOnly.upBarPct, 0);
    assert.equal(downOnly.downBarPct, 100);

    const upOnly = computeAppTrafficSegments(250, 0, 1000);
    assert.equal(upOnly.totalSharePct, 25);
    assert.equal(upOnly.upBarPct, 100);
    assert.equal(upOnly.downBarPct, 0);

    const mixed = computeAppTrafficSegments(200, 800, 2000);
    assert.equal(mixed.totalBytes, 1000);
    assert.equal(mixed.totalSharePct, 50);
    assert.equal(mixed.upBarPct, 20);
    assert.equal(mixed.downBarPct, 80);
    assert.equal(mixed.upWithinAppPct, 20);
    assert.equal(mixed.downWithinAppPct, 80);

    const zeroGrand = computeAppTrafficSegments(100, 200, 0);
    assert.equal(zeroGrand.totalSharePct, 0);
  });
});
