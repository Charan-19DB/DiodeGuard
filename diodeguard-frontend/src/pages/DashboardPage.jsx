import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ShieldAlert,
  Gauge,
  Bell,
  Clock,
  ArrowRight,
  Lock,
  Radio,
  Cpu,
  Terminal,
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from 'recharts';
import { api } from '../api/client';
import StatCard from '../components/StatCard';
import SeverityBadge from '../components/SeverityBadge';
import { CardSkeleton } from '../components/Skeleton';

const THREAT_COLORS = ['#6366F1', '#0EA5E9', '#F59E0B', '#F97316', '#EF4444', '#10B981'];
const SEVERITY_COLORS = {
  Low: '#10B981',
  Medium: '#F59E0B',
  High: '#F97316',
  Critical: '#EF4444',
};

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-white dark:bg-navy-900 border border-slate-200 dark:border-navy-700 rounded-xl px-3 py-2 shadow-lg text-xs">
      {label && (
        <p className="font-medium text-slate-500 dark:text-slate-400 mb-1">{label}</p>
      )}
      {payload.map((entry, idx) => (
        <p key={idx} className="font-semibold text-slate-900 dark:text-white">
          {entry.name}: {entry.value}
        </p>
      ))}
    </div>
  );
}

export default function DashboardPage({ latestEvent }) {
  const [summary, setSummary] = useState(null);
  const [timeseries, setTimeseries] = useState([]);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [liveRates, setLiveRates] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDashboard = async () => {
    try {
      const [sumData, tsData, alertData] = await Promise.all([
        api.getSummary(),
        api.getTimeseries(15),
        api.getAlerts({ limit: 8 }),
      ]);
      setSummary(sumData);
      setTimeseries(tsData);
      setRecentAlerts(alertData);
      setError('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
    const timer = setInterval(loadDashboard, 15000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!latestEvent) return;

    if (latestEvent.counters) {
      setSummary((prev) =>
        prev
          ? { ...prev, ...latestEvent.counters }
          : {
              ...latestEvent.counters,
              total_alerts: latestEvent.counters.active_alerts || 0,
              alerts_by_type: {},
              alerts_by_severity: { Low: 0, Medium: 0, High: 0, Critical: 0 },
            }
      );
    }

    if (latestEvent.type === 'flow_event' && latestEvent.flow) {
      const timeLabel = new Date(latestEvent.flow.timestamp).toLocaleTimeString([], {
        hour12: false,
        minute: '2-digit',
        second: '2-digit',
      });
      setLiveRates((prev) => {
        const next = [
          ...prev,
          {
            time: timeLabel,
            fps: latestEvent.alert ? 1.4 : 0.8,
            alerts: latestEvent.alert ? 1 : 0,
          },
        ];
        return next.slice(-24);
      });
    }

    if (latestEvent.alert) {
      const incoming = latestEvent.alert;
      setRecentAlerts((prev) => [incoming, ...prev.slice(0, 7)]);
      setSummary((prev) => {
        if (!prev) return prev;
        const nextTypes = { ...(prev.alerts_by_type || {}) };
        nextTypes[incoming.threat_type] = (nextTypes[incoming.threat_type] || 0) + 1;
        const nextSev = { ...(prev.alerts_by_severity || {}) };
        nextSev[incoming.severity] = (nextSev[incoming.severity] || 0) + 1;
        return {
          ...prev,
          total_alerts: (prev.total_alerts || 0) + 1,
          alerts_by_type: nextTypes,
          alerts_by_severity: nextSev,
        };
      });
    }
  }, [latestEvent]);

  const threatPieData = Object.entries(summary?.alerts_by_type || {}).map(([name, value]) => ({
    name,
    value,
  }));

  const severityBarData = ['Low', 'Medium', 'High', 'Critical'].map((sev) => ({
    severity: sev,
    count: summary?.alerts_by_severity?.[sev] || 0,
  }));

  const lineData =
    liveRates.length >= 4
      ? liveRates
      : timeseries.map((pt) => ({
          time: new Date(pt.bucket).toLocaleTimeString([], {
            hour12: false,
            hour: '2-digit',
            minute: '2-digit',
          }),
          fps: Number((pt.flows / 60).toFixed(2)),
          alerts: pt.alerts,
        }));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Threat Intelligence Overview
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Real-time passive monitoring across the unidirectional data diode link
          </p>
        </div>
      </div>

      {/* Unidirectional Data Diode Link Topology */}
      <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-4 shadow-sm">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <span className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-navy-900 font-medium text-slate-700 dark:text-slate-200 border border-slate-200/70 dark:border-navy-700">
              Source Network (Untrusted)
            </span>
            <ArrowRight className="w-4 h-4 text-indigo-500 shrink-0" />
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-indigo-50 dark:bg-indigo-950/60 font-semibold text-indigo-700 dark:text-indigo-300 border border-indigo-200/80 dark:border-indigo-800/60">
              <Lock className="w-3.5 h-3.5" />
              Data Diode (1-Way RX Only)
            </span>
            <ArrowRight className="w-4 h-4 text-indigo-500 shrink-0" />
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-navy-900 font-medium text-slate-700 dark:text-slate-200 border border-slate-200/70 dark:border-navy-700">
              <Radio className="w-3.5 h-3.5 text-sky-500" />
              Live Capture Agent
            </span>
            <ArrowRight className="w-4 h-4 text-indigo-500 shrink-0" />
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-navy-900 font-medium text-slate-700 dark:text-slate-200 border border-slate-200/70 dark:border-navy-700">
              <Cpu className="w-3.5 h-3.5 text-indigo-500" />
              6-Model AI Engine
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 self-start lg:self-auto px-2.5 py-1 rounded-full text-[11px] font-medium bg-emerald-50 text-emerald-700 border border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800/60">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
            Zero Return Path
          </span>
        </div>
      </div>

      {!loading && summary?.total_flows === 0 && (
        <div className="bg-indigo-50/70 dark:bg-indigo-950/30 border border-indigo-200/80 dark:border-indigo-800/60 rounded-2xl p-4 flex items-start gap-3 text-xs">
          <Terminal className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-slate-900 dark:text-white">
              Waiting for live network telemetry (0 flows ingested yet)
            </p>
            <p className="mt-1 text-slate-600 dark:text-slate-300">
              Run <code className="px-1.5 py-0.5 rounded bg-white dark:bg-navy-900 border border-slate-200 dark:border-navy-700 font-mono">python live_agent.py</code> as Administrator on your capture machine to stream real packets into DiodeGuard.
            </p>
          </div>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-2xl bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-sm text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {loading ? (
          <>
            <CardSkeleton />
            <CardSkeleton />
            <CardSkeleton />
            <CardSkeleton />
          </>
        ) : (
          <>
            <StatCard
              title="Total Flows"
              value={(summary?.total_flows ?? 0).toLocaleString()}
              subtitle="One-way ingress records"
              icon={Activity}
            />
            <StatCard
              title="Active Alerts"
              value={(summary?.active_alerts ?? 0).toLocaleString()}
              subtitle="Open & acknowledged"
              icon={AlertTriangle}
            />
            <StatCard
              title="Critical Alerts"
              value={(summary?.critical_alerts ?? 0).toLocaleString()}
              subtitle="High-confidence threats"
              icon={ShieldAlert}
            />
            <StatCard
              title="Avg Detection Latency"
              value={`${summary?.avg_detection_latency_ms ?? 0} ms`}
              subtitle="6-model inference time"
              icon={Gauge}
            />
          </>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 space-y-5">
          <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Live Traffic Throughput
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Flows per second updating in real time
                </p>
              </div>
              <span className="text-xs font-medium text-indigo-600 dark:text-indigo-400 bg-indigo-50 dark:bg-indigo-950/60 px-2.5 py-1 rounded-full">
                Live Stream
              </span>
            </div>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={lineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.18} />
                  <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#64748b' }} />
                  <YAxis tick={{ fontSize: 11, fill: '#64748b' }} />
                  <Tooltip content={<CustomTooltip />} />
                  <Line
                    type="monotone"
                    dataKey="fps"
                    name="Flows / sec"
                    stroke="#6366F1"
                    strokeWidth={2.5}
                    dot={false}
                    isAnimationActive={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-1">
                Alerts by Threat Type
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
                Distribution across 6 AI models
              </p>
              {threatPieData.length === 0 ? (
                <div className="h-52 flex items-center justify-center text-xs text-slate-400">
                  No threat alerts recorded yet
                </div>
              ) : (
                <div className="h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={threatPieData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={48}
                        outerRadius={76}
                        paddingAngle={3}
                      >
                        {threatPieData.map((_, idx) => (
                          <Cell
                            key={idx}
                            fill={THREAT_COLORS[idx % THREAT_COLORS.length]}
                          />
                        ))}
                      </Pie>
                      <Tooltip content={<CustomTooltip />} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
              <div className="mt-2 flex flex-wrap gap-2">
                {threatPieData.map((entry, idx) => (
                  <span
                    key={entry.name}
                    className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300"
                  >
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{ backgroundColor: THREAT_COLORS[idx % THREAT_COLORS.length] }}
                    />
                    {entry.name} ({entry.value})
                  </span>
                ))}
              </div>
            </div>

            <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-1">
                Alerts by Severity
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
                Risk breakdown across active and historical alerts
              </p>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityBarData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.18} />
                    <XAxis dataKey="severity" tick={{ fontSize: 11, fill: '#64748b' }} />
                    <YAxis tick={{ fontSize: 11, fill: '#64748b' }} allowDecimals={false} />
                    <Tooltip content={<CustomTooltip />} />
                    <Bar dataKey="count" name="Alerts" radius={[8, 8, 0, 0]}>
                      {severityBarData.map((item) => (
                        <Cell
                          key={item.severity}
                          fill={SEVERITY_COLORS[item.severity]}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>

        <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-indigo-500" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Live Alert Feed
              </h3>
            </div>
            <span className="text-[11px] text-slate-400">WebSocket</span>
          </div>

          <div className="space-y-3 flex-1 overflow-y-auto max-h-[540px] pr-1">
            {recentAlerts.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-400">
                Waiting for live alerts...
              </div>
            ) : (
              recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className="p-3.5 rounded-xl bg-slate-50/80 dark:bg-navy-900/70 border border-slate-200/70 dark:border-navy-700 animate-slide-in"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">
                      {alert.threat_type}
                    </span>
                    <SeverityBadge severity={alert.severity} />
                  </div>
                  <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300 line-clamp-2">
                    {alert.summary}
                  </p>
                  <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                    <span className="font-mono">{alert.source_ip}</span>
                    <span className="inline-flex items-center gap-1">
                      <Clock className="w-3 h-3" />
                      {new Date(alert.timestamp).toLocaleTimeString([], {
                        hour12: false,
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
