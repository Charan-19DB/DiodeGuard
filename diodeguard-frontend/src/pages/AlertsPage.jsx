import { useEffect, useState } from 'react';
import { Search, CheckCircle2, ShieldCheck, Download } from 'lucide-react';
import { api, formatLocalTime } from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import AlertDetailDrawer from '../components/AlertDetailDrawer';
import { TableSkeleton } from '../components/Skeleton';

const THREAT_OPTIONS = [
  'all',
  'DDoS',
  'Botnet C2',
  'DGA',
  'Encrypted Malware',
  'Reconnaissance',
  'Data Exfiltration',
];

export default function AlertsPage({ latestEvent }) {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [threatType, setThreatType] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [selected, setSelected] = useState(null);
  const [updating, setUpdating] = useState(false);

  const fetchAlerts = async () => {
    try {
      const data = await api.getAlerts({
        threat_type: threatType,
        severity,
        status: statusFilter,
        search,
      });
      setAlerts(data);
      setError('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [threatType, severity, statusFilter]);

  useEffect(() => {
    if (!latestEvent) return;
    if (latestEvent.alert) {
      fetchAlerts();
    } else if (latestEvent.type === 'alert_updated') {
      setAlerts((prev) =>
        prev.map((a) =>
          a.id === latestEvent.alert_id
            ? { ...a, status: latestEvent.status, acknowledged_by: latestEvent.acknowledged_by }
            : a
        )
      );
    }
  }, [latestEvent]);

  const handleUpdateStatus = async (id, nextStatus, e) => {
    if (e) e.stopPropagation();
    setUpdating(true);
    try {
      const updated = await api.updateAlertStatus(id, nextStatus);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      if (selected?.id === id) setSelected(updated);
    } catch (err) {
      setError(err.message);
    } finally {
      setUpdating(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
          Security Alerts
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Inspect, acknowledge, and resolve unidirectional threat detections
        </p>
      </div>

      <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-4 shadow-sm flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchAlerts()}
            placeholder="Search IP, threat, or summary..."
            className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
          />
        </div>

        <select
          value={threatType}
          onChange={(e) => setThreatType(e.target.value)}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
        >
          {THREAT_OPTIONS.map((opt) => (
            <option key={opt} value={opt}>
              {opt === 'all' ? 'All Threat Types' : opt}
            </option>
          ))}
        </select>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
        >
          {['all', 'Low', 'Medium', 'High', 'Critical'].map((opt) => (
            <option key={opt} value={opt}>
              {opt === 'all' ? 'All Severities' : opt}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-sm"
        >
          {['all', 'open', 'acknowledged', 'resolved'].map((opt) => (
            <option key={opt} value={opt}>
              {opt === 'all' ? 'All Statuses' : opt}
            </option>
          ))}
        </select>

        <button
          onClick={fetchAlerts}
          className="px-4 py-2 rounded-xl bg-gradient-to-r from-indigo-500 to-sky-500 text-white text-sm font-medium hover:opacity-95 transition"
        >
          Apply
        </button>

        <button
          onClick={() => {
            if (!alerts.length) return;
            const headers = ['ID', 'Timestamp', 'Threat Type', 'Severity', 'Status', 'Source IP', 'Destination IP', 'Destination Port', 'Protocol', 'Confidence', 'Model', 'Summary'];
            const escape = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
            const rows = alerts.map((a) => [
              a.id,
              a.timestamp,
              a.threat_type,
              a.severity,
              a.status,
              a.source_ip,
              a.destination_ip,
              a.destination_port,
              a.protocol,
              `${(a.confidence * 100).toFixed(1)}%`,
              a.model_name,
              a.summary,
            ].map(escape).join(','));
            const blob = new Blob([[headers.join(','), ...rows].join('\n')], { type: 'text/csv;charset=utf-8;' });
            const url = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = url;
            link.download = 'diodeguard-alerts.csv';
            link.click();
            URL.revokeObjectURL(url);
          }}
          disabled={!alerts.length}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-900 text-slate-700 dark:text-slate-200 text-sm font-medium hover:bg-slate-100 dark:hover:bg-navy-700 transition disabled:opacity-40"
        >
          <Download className="w-4 h-4" />
          Export CSV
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
        ) : alerts.length === 0 ? (
          <div className="py-16 text-center text-sm text-slate-400">
            No alerts match the current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 dark:bg-navy-900/70 text-xs uppercase text-slate-500 dark:text-slate-400 border-b border-slate-200/80 dark:border-navy-700">
                <tr>
                  <th className="px-5 py-3.5 font-medium">Time</th>
                  <th className="px-5 py-3.5 font-medium">Threat</th>
                  <th className="px-5 py-3.5 font-medium">Severity</th>
                  <th className="px-5 py-3.5 font-medium">Source → Destination</th>
                  <th className="px-5 py-3.5 font-medium">Confidence</th>
                  <th className="px-5 py-3.5 font-medium">Status</th>
                  <th className="px-5 py-3.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-navy-700">
                {alerts.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => setSelected(a)}
                    className="cursor-pointer hover:bg-slate-50/80 dark:hover:bg-navy-900/50 transition"
                  >
                    <td className="px-5 py-3.5 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatLocalTime(a.timestamp, true)}
                    </td>
                    <td className="px-5 py-3.5 font-medium text-slate-900 dark:text-white">
                      {a.threat_type}
                    </td>
                    <td className="px-5 py-3.5">
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-600 dark:text-slate-300">
                      {a.source_ip} → {a.destination_ip}:{a.destination_port}
                    </td>
                    <td className="px-5 py-3.5 text-xs font-medium">
                      {(a.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="px-5 py-3.5">
                      <span className="text-xs capitalize px-2.5 py-1 rounded-full bg-slate-100 dark:bg-navy-700 text-slate-700 dark:text-slate-300">
                        {a.status}
                      </span>
                    </td>
                    <td className="px-5 py-3.5 text-right whitespace-nowrap space-x-2">
                      {a.status === 'open' && (
                        <button
                          onClick={(e) => handleUpdateStatus(a.id, 'acknowledged', e)}
                          className="text-xs px-2.5 py-1 rounded-lg border border-slate-200 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-700 transition"
                        >
                          Acknowledge
                        </button>
                      )}
                      {a.status !== 'resolved' ? (
                        <button
                          onClick={(e) => handleUpdateStatus(a.id, 'resolved', e)}
                          className="inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-100 transition"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Resolve
                        </button>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Done
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <AlertDetailDrawer
        alert={selected}
        onClose={() => setSelected(null)}
        onUpdateStatus={(id, st) => handleUpdateStatus(id, st)}
        updating={updating}
      />
    </div>
  );
}
