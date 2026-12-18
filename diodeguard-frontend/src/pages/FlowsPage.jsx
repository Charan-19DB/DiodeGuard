import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { api } from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import { TableSkeleton } from '../components/Skeleton';

const LABELS = [
  'all',
  'Normal',
  'DDoS',
  'Botnet C2',
  'DGA',
  'Encrypted Malware',
  'Reconnaissance',
  'Data Exfiltration',
];

export default function FlowsPage() {
  const [data, setData] = useState({ items: [], total: 0, page: 1, total_pages: 1 });
  const [page, setPage] = useState(1);
  const [label, setLabel] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [minutes, setMinutes] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchFlows = async (targetPage = page) => {
    setLoading(true);
    try {
      const res = await api.getFlows({
        page: targetPage,
        page_size: 15,
        label,
        severity,
        minutes: minutes || undefined,
        search,
      });
      setData(res);
      setError('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFlows(page);
  }, [page, label, severity, minutes]);

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
          Unidirectional Flow Telemetry
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Paginated ingress flow records with 60-second entropy and beaconing CV telemetry
        </p>
      </div>

      <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-4 shadow-sm flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchFlows(1)}
            placeholder="Filter by IP or protocol..."
            className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
          />
        </div>

        <select
          value={label}
          onChange={(e) => {
            setPage(1);
            setLabel(e.target.value);
          }}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
        >
          {LABELS.map((l) => (
            <option key={l} value={l}>
              {l === 'all' ? 'All Labels' : l}
            </option>
          ))}
        </select>

        <select
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
        >
          {['all', 'Low', 'Medium', 'High', 'Critical'].map((s) => (
            <option key={s} value={s}>
              {s === 'all' ? 'All Severities' : s}
            </option>
          ))}
        </select>

        <select
          value={minutes}
          onChange={(e) => {
            setPage(1);
            setMinutes(e.target.value);
          }}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
        >
          <option value="">All Time</option>
          <option value="5">Last 5 min</option>
          <option value="15">Last 15 min</option>
          <option value="60">Last 1 hour</option>
        </select>

        <button
          onClick={() => {
            setPage(1);
            fetchFlows(1);
          }}
          className="px-4 py-2 rounded-xl bg-gradient-to-r from-indigo-500 to-sky-500 text-white text-sm font-medium hover:opacity-95 transition"
        >
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-2xl bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-sm text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-5">
            <TableSkeleton />
          </div>
        ) : data.items.length === 0 ? (
          <div className="py-16 text-center text-sm text-slate-400">
            No flows found for the selected filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 dark:bg-navy-900/70 text-xs uppercase text-slate-500 dark:text-slate-400 border-b border-slate-200/80 dark:border-navy-700">
                <tr>
                  <th className="px-5 py-3.5 font-medium">Time</th>
                  <th className="px-5 py-3.5 font-medium">Source → Destination</th>
                  <th className="px-5 py-3.5 font-medium">Proto</th>
                  <th className="px-5 py-3.5 font-medium">Packets / Avg Size</th>
                  <th className="px-5 py-3.5 font-medium">Entropy / CV</th>
                  <th className="px-5 py-3.5 font-medium">Prediction</th>
                  <th className="px-5 py-3.5 font-medium">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-navy-700">
                {data.items.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-50/70 dark:hover:bg-navy-900/40">
                    <td className="px-5 py-3 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {new Date(f.timestamp).toLocaleTimeString([], { hour12: false })}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-700 dark:text-slate-200">
                      {f.source_ip} → {f.destination_ip}:{f.destination_port}
                    </td>
                    <td className="px-5 py-3 text-xs font-medium">{f.protocol}</td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600 dark:text-slate-300">
                      {f.packet_count} / {f.avg_packet_size} B
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600 dark:text-slate-300">
                      H={f.port_entropy_60s.toFixed(2)} | CV={f.beaconing_cv_60s.toFixed(3)}
                    </td>
                    <td className="px-5 py-3 text-xs font-medium text-slate-900 dark:text-white">
                      {f.predicted_label}{' '}
                      <span className="text-slate-400">({(f.confidence * 100).toFixed(0)}%)</span>
                    </td>
                    <td className="px-5 py-3">
                      <SeverityBadge severity={f.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="px-5 py-3.5 border-t border-slate-200/80 dark:border-navy-700 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span>
            Showing page {data.page} of {data.total_pages} ({data.total.toLocaleString()} total flows)
          </span>
          <div className="flex items-center gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-navy-700 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-navy-700"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              disabled={page >= data.total_pages}
              onClick={() => setPage((p) => Math.min(data.total_pages, p + 1))}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-navy-700 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-navy-700"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
