// Fixed arrival rate: k6 starts RATE requests every second even when responses
// are slow, so a slow gateway cannot hide its latency by slowing the test.
import http from 'k6/http';

export const options = {
  discardResponseBodies: true,
  systemTags: ['status'],
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
  scenarios: {
    load: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.RATE),
      timeUnit: '1s',
      duration: __ENV.DURATION,
      preAllocatedVUs: 100,
      maxVUs: 1000,
    },
  },
};

export default function () {
  http.get(__ENV.URL, { headers: { Host: 'api.bench.test', ...(__ENV.KEY && __ENV.URL.includes('/key/') ? { 'X-API-Key': __ENV.KEY } : {}) } });
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (name, key) => (m[name] ? m[name].values[key] : 0);
  const t = m.http_req_duration.values;
  const out = {
    requests: v('http_reqs', 'count'),
    rate: v('http_reqs', 'rate'),
    failed: v('http_req_failed', 'passes'),
    dropped: v('dropped_iterations', 'count'),
    avg_ms: t.avg, med_ms: t.med, p95_ms: t['p(95)'], p99_ms: t['p(99)'], max_ms: t.max,
  };
  return { [__ENV.OUT]: JSON.stringify(out, null, 2) + '\n' };
}
