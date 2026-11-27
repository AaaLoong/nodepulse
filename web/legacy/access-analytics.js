// Loaded inside the panel closure so requests share its session and error presentation.
  const accessView = { data: null, sources: [], apps: [], appPage: 1, selectedApp: "", detailPage: 1, generation: 0, controller: null };
  function accessQuery(withSource = true) {
    const q = new URLSearchParams({ hours: $("aaRange").value });
    for (const [key, id] of [["inbound", "aaInbound"], ["search", "aaSearch"]]) {
      const value = $(id).value.trim(); if (value) q.set(key, value);
    }
    const client = $("aaClient").value;
    if (client.startsWith("client:")) q.set("client_id", client.slice(7));
    else if (client) q.set("email", client);
    if (withSource && $("aaSource").value.trim()) q.set("source_ip", $("aaSource").value.trim());
    return q;
  }
  function accessOptions(id, items, key, label) {
    const el = $(id), selected = el.value;
    const first = id === "aaInbound" ? "全部入站" : "全部客户端";
    const options = new Map(items.map(item => [String(item[key]), label(item)]));
    if (selected && !options.has(selected)) options.set(selected, selected);
    el.innerHTML = `<option value="">${first}</option>` + [...options].map(([value, title]) => `<option value="${esc(value)}">${esc(title)}</option>`).join("");
    el.value = selected;
  }
  function accessSpeed(up, down) {
    return `<span class="access-up">↑ ${esc(fmtBytes(up || 0))}/秒</span><br><span class="access-down">↓ ${esc(fmtBytes(down || 0))}/秒</span>`;
  }
  function renderAccessSources() {
    const selected = $("aaSource").value.trim(), clients = new Map();
    for (const client of accessView.data?.client_options || []) {
      for (const identity of [client.identity, ...(client.aliases || [])]) clients.set(identity, client);
    }
    const rows = accessView.sources.slice().sort((a, b) => $("aaSort").value === "rate" ? b.up_rate + b.down_rate - a.up_rate - a.down_rate : $("aaSort").value === "recent" ? b.last_seen - a.last_seen : b.up + b.down - a.up - a.down);
    $("aaSourceList").innerHTML = rows.length ? rows.map(source => `<div class="access-source ${source.source_ip === selected ? "selected" : ""}">
      <button class="access-app-button" data-source="${esc(source.source_ip)}" type="button" style="padding:0;color:var(--text);min-width:0"><strong>${esc(source.source_ip)}</strong></button>
      <div class="access-source-meta muted">${esc(source.location || "归属地未知")} ${source.recent_active ? '<span class="pill pill-vless">最近活跃</span>' : '<span class="pill pill-gray">暂无活动</span>'}</div>
      <div class="access-source-meta"><strong>${esc(fmtBytes(source.up + source.down))}</strong><span class="muted">${source.connections} 次连接 · ${source.targets} 个目标</span></div>
      <div class="access-speed">${accessSpeed(source.up_rate, source.down_rate)}</div>
      <div class="access-source-meta">${(source.emails || []).map(email => { const client = clients.get(email); return `<button type="button" class="access-client-chip" data-client="${esc(client?.id ? "client:" + client.id : email)}" title="精确筛选此客户端">${esc(client?.name || email)}</button>`; }).join("")}</div>
    </div>`).join("") : '<div class="access-empty">此时间范围暂无接入记录</div>';
  }
  function renderAccessApps() {
    const keyword = $("aaAppSearch").value.trim().toLowerCase();
    const apps = accessView.apps.filter(app => !keyword || app.name.toLowerCase().includes(keyword));
    const pages = Math.max(1, Math.ceil(apps.length / 15));
    accessView.appPage = Math.min(accessView.appPage, pages);
    const total = accessView.apps.reduce((n, app) => n + app.up + app.down, 0);
    $("aaAppBody").innerHTML = apps.length ? apps.slice((accessView.appPage - 1) * 15, accessView.appPage * 15).map(app => {
      const share = total ? (100 * (app.up + app.down) / total) : 0;
      return `<tr><td><button class="access-app-button" data-application="${esc(app.id)}" type="button">${esc(app.name)} ›</button>${app.recent_active ? '<div class="muted" style="font-size:11px">最近活跃</div>' : ''}</td>
        <td><strong>${esc(fmtBytes(app.up + app.down))}</strong> <span class="muted">${share.toFixed(1)}%</span><div class="access-share"><span style="width:${share.toFixed(1)}%"></span></div></td>
        <td class="mono">↑ ${esc(fmtBytes(app.up))}<br>↓ ${esc(fmtBytes(app.down))}</td><td>${accessSpeed(app.up_rate, app.down_rate)}</td><td>${app.targets} 个目标<br><span class="muted">${app.connections} 次连接</span></td></tr>`;
    }).join("") : '<tr><td colspan="5" class="access-empty">暂无匹配的应用流量</td></tr>';
    $("aaAppPageInfo").textContent = `共 ${apps.length} 项 · 第 ${accessView.appPage} / ${pages} 页`;
    $("aaAppPrev").disabled = accessView.appPage <= 1; $("aaAppNext").disabled = accessView.appPage >= pages;
  }
  async function loadAccessAnalytics() {
    if (accessView.controller) accessView.controller.abort();
    const controller = new AbortController(); accessView.controller = controller;
    const generation = ++accessView.generation;
    const q = accessQuery(), all = accessQuery(false);
    if (!accessView.data) {
      $("aaSourceList").innerHTML = '<div class="access-empty">正在加载接入来源…</div>';
      $("aaAppBody").innerHTML = '<tr><td colspan="5" class="access-empty">正在加载应用流量…</td></tr>';
    }
    try {
      const [data, applications, otherSources] = await Promise.all([
        apiFetch("/stats/access-analytics?" + q, { signal: controller.signal }),
        apiFetch("/stats/access-analytics/applications?" + q, { signal: controller.signal }),
        q.has("source_ip") ? apiFetch("/stats/access-analytics?" + all, { signal: controller.signal }) : Promise.resolve(null)
      ]);
      if (generation !== accessView.generation || !state.session.authenticated || state.tab !== "access") return;
      accessView.data = data; accessView.sources = (otherSources || data).sources || []; accessView.apps = applications.applications || [];
      $("aaError").style.display = "none";
      const totals = data.totals || {};
      $("aaTotal").textContent = fmtBytes((totals.up || 0) + (totals.down || 0));
      $("aaSplit").textContent = `上传 ${fmtBytes(totals.up)} · 下载 ${fmtBytes(totals.down)}`;
      $("aaRate").textContent = fmtBytes((totals.up_rate || 0) + (totals.down_rate || 0)) + "/秒";
      $("aaSourcesCount").textContent = totals.source_count || 0;
      $("aaActiveCount").textContent = `最近活跃 ${(data.sources || []).filter(s => s.recent_active).length}`;
      $("aaTargets").textContent = totals.target_count || 0; $("aaConnections").textContent = `连接 ${totals.connections || 0}`;
      const status = { collecting: "采集正常", waiting: "等待首批流量数据", stale: "采集延迟，请检查内核采集状态", error: "采集异常，请查看服务日志" }[data.status] || "采集状态未知";
      $("aaNotice").textContent = `${status} · ${data.updated_at ? "更新于 " + fmtDateTime(data.updated_at / 1000) : "从启用时开始统计"}${data.geo_ready === false ? " · 归属地数据库不可用" : ""}${data.dropped || data.corrupt ? ` · 检测到 ${data.dropped || 0} 条容量溢出、${data.corrupt || 0} 条损坏记录` : ""}`;
      $("aaSelection").textContent = $("aaSource").value.trim() ? "来源：" + $("aaSource").value.trim() : "全部来源";
      accessOptions("aaInbound", data.inbound_options || [], "tag", i => `${i.remark || i.tag} · ${i.port}`);
      accessOptions("aaClient", (data.client_options || []).map(c => ({...c, filter: c.id ? "client:" + c.id : c.identity})), "filter", c => c.name + (c.deleted ? "（已删除）" : ""));
      renderAccessSources(); renderAccessApps();
    } catch (error) {
      if (error.name === "AbortError" || generation !== accessView.generation || !state.session.authenticated) return;
      $("aaError").textContent = notificationText(error) + (accessView.data ? " 当前显示上次查询结果。" : "");
      $("aaError").style.display = "block";
      if (!accessView.data) { $("aaSourceList").innerHTML = '<div class="access-empty">加载失败，请点击查询重试</div>'; $("aaAppBody").innerHTML = '<tr><td colspan="5" class="access-empty">加载失败，请点击查询重试</td></tr>'; }
    }
  }
  async function loadAccessApplication(id, page = 1) {
    accessView.selectedApp = id; accessView.detailPage = page;
    const query = accessQuery(); query.set("application", id); query.set("page", String(page));
    const scope = query.toString(); accessView.detailScope = scope;
    openModal("应用访问明细", '<div class="access-empty">正在加载目标明细…</div>', '<button class="btn btn-secondary" data-close-modal>关闭</button>', true);
    try {
      const data = await apiFetch("/stats/access-analytics/applications?" + query);
      if (accessView.detailScope !== scope || !state.session.authenticated || !$("modalBackdrop").classList.contains("open")) return;
      const detail = data.details; if (!detail) throw new Error("未找到此应用的明细");
      const kinds = { domain: "域名后缀", full: "完整域名", regexp: "正则规则", cidr: "地址网段" };
      const pages = Math.max(1, Math.ceil(detail.total / detail.page_size));
      openModal(detail.name + " · 目标明细", `<div class="muted" style="margin-bottom:12px">${esc($("aaSelection").textContent)} · 共 ${detail.total} 个目标组合</div><div class="table-wrap"><table><thead><tr><th>目标 / 端口</th><th>协议 / 出站</th><th>上传 / 下载</th><th>连接</th><th>分类依据</th></tr></thead><tbody>${detail.items.length ? detail.items.map(item => `<tr><td class="access-detail-target mono">${esc(item.target)}<br><span class="muted">端口 ${item.port}</span></td><td>${esc(item.network === "tcp" ? "可靠传输" : item.network === "udp" ? "数据报" : item.network)}<br>${esc(item.outbound === "direct" ? "直连" : item.outbound === "blocked" ? "拦截" : item.outbound)}</td><td>↑ ${esc(fmtBytes(item.up))}<br>↓ ${esc(fmtBytes(item.down))}</td><td>${item.connections}</td><td>${(item.rules || []).map(rule => `<div>${esc(kinds[rule.kind] || "规则")}：<span class="mono">${esc(rule.pattern)}</span><div class="muted" style="font-size:11px">${esc(rule.source)}</div></div>`).join("") || "未命中已知应用规则"}</td></tr>`).join("") : '<tr><td colspan="5" class="access-empty">此范围暂无目标记录</td></tr>'}</tbody></table></div><div class="access-pagination"><span>第 ${detail.page} / ${pages} 页</span><div><button class="btn btn-secondary btn-sm" id="aaDetailPrev" ${page <= 1 ? "disabled" : ""}>上一页</button> <button class="btn btn-secondary btn-sm" id="aaDetailNext" ${page >= pages ? "disabled" : ""}>下一页</button></div></div>`, '<button class="btn btn-secondary" data-close-modal>关闭</button>', true);
      $("aaDetailPrev").onclick = () => loadAccessApplication(id, page - 1); $("aaDetailNext").onclick = () => loadAccessApplication(id, page + 1);
    } catch (error) {
      if (accessView.detailScope !== scope || !state.session.authenticated || !$("modalBackdrop").classList.contains("open")) return;
      openModal("应用明细加载失败", `<div class="alert-err" style="display:block" role="alert">${esc(notificationText(error))}</div>`, '<button class="btn btn-primary" id="aaDetailRetry">重试</button><button class="btn btn-secondary" data-close-modal>关闭</button>', true);
      $("aaDetailRetry").onclick = () => loadAccessApplication(id, page);
    }
  }
  $("aaFilterForm").addEventListener("submit", event => { event.preventDefault(); accessView.appPage = 1; loadAccessAnalytics(); });
  $("aaReset").onclick = () => { for (const id of ["aaInbound", "aaClient", "aaSource", "aaSearch", "aaAppSearch"]) $(id).value = ""; $("aaRange").value = "24"; accessView.appPage = 1; loadAccessAnalytics(); };
  $("aaAllSources").onclick = () => { $("aaSource").value = ""; accessView.appPage = 1; loadAccessAnalytics(); };
  $("aaSourceList").addEventListener("click", event => {
    const client = event.target.closest("[data-client]"), source = event.target.closest("[data-source]");
    if (client) {
      const select = $("aaClient");
      if (![...select.options].some(option => option.value === client.dataset.client)) select.add(new Option(client.textContent, client.dataset.client));
      select.value = client.dataset.client;
    }
    else if (source) $("aaSource").value = source.dataset.source;
    else return;
    accessView.appPage = 1; loadAccessAnalytics();
  });
  $("aaAppBody").addEventListener("click", event => { const row = event.target.closest("[data-application]"); if (row) loadAccessApplication(row.dataset.application); });
  $("aaSort").onchange = renderAccessSources;
  $("aaAppSearch").oninput = () => { accessView.appPage = 1; renderAccessApps(); };
  $("aaAppPrev").onclick = () => { accessView.appPage--; renderAccessApps(); };
  $("aaAppNext").onclick = () => { accessView.appPage++; renderAccessApps(); };
  setInterval(() => { if (state.session.authenticated && state.tab === "access" && !document.hidden && $("aaAuto").checked) loadAccessAnalytics(); }, 5000);
  function clearAccessView() {
    accessView.generation++; accessView.controller?.abort(); accessView.detailScope = "";
    accessView.data = null; accessView.sources = []; accessView.apps = [];
    for (const id of ["aaSourceList", "aaAppBody"]) $(id).textContent = "";
  }
