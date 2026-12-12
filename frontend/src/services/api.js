const API_BASE = '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }

  if (!res.ok) {
    const msg =
      (Array.isArray(data?.detail)
        ? data.detail.map((d) => d.msg || JSON.stringify(d)).join('; ')
        : data?.detail) ||
      data?.error ||
      `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

export const api = {
  health: () => request('/health'),
  sources: () => request('/sources'),
  dashboardStats: () => request('/dashboard/stats'),
  intelligenceFeed: ({ q = '', severity = 'all', source = 'all' } = {}) => {
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (severity && severity !== 'all') params.set('severity', severity);
    if (source && source !== 'all') params.set('source', source);
    return request(`/intelligence/feed?${params.toString()}`);
  },
  collectIntelligence: (sourceIds, topicFilter = '') =>
    request('/intelligence/collect', {
      method: 'POST',
      body: JSON.stringify({
        source_ids: sourceIds,
        topic_filter: topicFilter || null,
      }),
    }),
  investigateCve: (cveId, assetExposure = 'unknown') =>
    request('/investigate/cve', {
      method: 'POST',
      body: JSON.stringify({
        cve_id: cveId,
        asset_exposure: assetExposure,
      }),
    }),
  investigateDomain: (indicator) =>
    request('/investigate/domain', {
      method: 'POST',
      body: JSON.stringify({ indicator }),
    }),
  investigateIp: (ipAddress) =>
    request('/investigate/ip', {
      method: 'POST',
      body: JSON.stringify({ ip_address: ipAddress }),
    }),
  listInvestigations: () => request('/investigations'),
  getInvestigation: (id) => request(`/investigations/${encodeURIComponent(id)}`),
  getCorrelations: (id = null) =>
    request(id ? `/correlations/${encodeURIComponent(id)}` : '/correlations'),
  getReportPdfUrl: (id) => `${API_BASE}/reports/${encodeURIComponent(id)}/pdf`,
};
